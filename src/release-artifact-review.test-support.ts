import { afterAll, expect } from "vitest";
import { spawn, spawnSync } from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as net from "net";
import * as path from "path";
import { pathToFileURL } from "url";
import * as zlib from "zlib";
import { startListening } from "./broker/start-listening.test-support";

/**
 * Fixtures and runners shared by the tests of
 * scripts/release-artifact-review.mjs: tarballs built file-by-file, the
 * script spawned on one and its census parsed, and a copy of the script whose
 * scanner resolution the test controls.
 *
 * Excluded from the build (tsconfig: `*.test-support.ts`) and from the test
 * glob (`*.test.ts`), so it ships in neither.
 */

export const REPO_ROOT = path.resolve(__dirname, "..");
export const SCRIPT = path.join(REPO_ROOT, "scripts", "release-artifact-review.mjs");
export const CHILD_ENV_MODULE = path.join(REPO_ROOT, "scripts", "child-env.mjs");
export const RETRACTED_CLAIMS_MODULE = path.join(REPO_ROOT, "scripts", "retracted-claims.mjs");
export const OWN_PACKAGE_PINS_MODULE = path.join(REPO_ROOT, "scripts", "own-package-pins.mjs");

export const CHECKS = [
  "entry-allowlist",
  "no-dotfiles",
  "no-test-material",
  "dist-containment",
  "no-install-scripts",
  "pinned-first-party-deps",
  "no-retracted-claims",
  "npm-audit",
  "global-install-smoke",
  "credential-scan",
  "consumer-closure",
];

// ---------------------------------------------------------------------------
// Fixtures: tarballs built file-by-file
// ---------------------------------------------------------------------------

// Everything below executes files it just wrote — installed bins, stub
// scanners — so the scratch space must live on an exec-mounted filesystem.
// /tmp is noexec in some sandboxes; node_modules/.cache (gitignored,
// guaranteed present once vitest itself is installed) is not. The script's
// own work dir follows via TMPDIR.
const scratchBase = path.join(
  REPO_ROOT,
  "node_modules",
  ".cache",
  "release-review-tests",
);
fs.mkdirSync(scratchBase, { recursive: true });
export const tmpRoot = fs.mkdtempSync(path.join(scratchBase, "run-"));
afterAll(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

export const FIXTURE_CLI = [
  "#!/usr/bin/env node",
  "if (process.argv[2] === '--version') { console.log('0.0.0-fixture'); process.exit(0); }",
  "console.log('usage: fixture'); process.exit(0);",
  "",
].join("\n");

// A shipped file carrying a value of the planted control's class: a
// credential-named const assembled at runtime from parts, same shape the
// script plants (sk- + proj- + 48 repeated characters), so no
// credential-shaped literal exists in this repository either.
export const POISONED_DIST_FILE = [
  `const OPENAI_API_KEY = ${JSON.stringify("sk-" + "proj-" + "B".repeat(48))};`,
  "module.exports = { OPENAI_API_KEY };",
  "",
].join("\n");

export function fixturePackageJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify(
    {
      // Not an own-package name: the clean fixture's consumer closure must
      // hold zero own copies, so its consumer-closure check passes vacuously
      // with no advisory feed to read.
      name: "release-review-fixture",
      version: "0.0.0-fixture",
      license: "Apache-2.0",
      bin: {
        "secretless-ai": "dist/cli.js",
        "secretless-mcp": "dist/mcp-wrapper.js",
      },
      files: ["dist"],
      ...overrides,
    },
    null,
    2,
  );
}

export function healthyFiles(): Record<string, string> {
  return {
    "package/package.json": fixturePackageJson(),
    "package/README.md": "# fixture\n",
    "package/LICENSE": "Apache-2.0\n",
    "package/dist/cli.js": FIXTURE_CLI,
    "package/dist/mcp-wrapper.js": FIXTURE_CLI,
  };
}

/** A gzipped tarball with exactly these file entries, no directory entries. */
export function buildTarball(name: string, files: Record<string, string>): string {
  const stage = fs.mkdtempSync(path.join(tmpRoot, "stage-"));
  for (const [entry, content] of Object.entries(files)) {
    const target = path.join(stage, entry);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
    fs.chmodSync(target, 0o755);
  }
  const tarball = path.join(tmpRoot, name);
  const tar = spawnSync(
    "tar",
    ["-czf", tarball, "-C", stage, ...Object.keys(files)],
    { encoding: "utf-8" },
  );
  expect(tar.status, tar.stderr).toBe(0);
  return tarball;
}

export interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  census: Record<string, string>;
}

function parseCensus(stdout: string): Record<string, string> {
  const censusLine = /^census: (.+)$/m.exec(stdout);
  const census: Record<string, string> = {};
  if (censusLine) {
    for (const pair of censusLine[1].split(" ")) {
      const [check, status] = pair.split("=");
      census[check] = status;
    }
  }
  return census;
}

export function runReview(
  args: string[],
  options: {
    script?: string;
    env?: Record<string, string>;
    unset?: string[];
    timeout?: number;
    nodeArgs?: string[];
  } = {},
): Run {
  // The stand-in registry's variables, when the test file started one: the
  // script passes npm_config_* on to its npm children and to no other child.
  const env: Record<string, string | undefined> = {
    ...process.env,
    ...(standInRegistry?.env ?? {}),
    TMPDIR: tmpRoot,
    ...(options.env ?? {}),
  };
  for (const name of options.unset ?? []) delete env[name];
  const run = spawnSync(
    process.execPath,
    [...(options.nodeArgs ?? []), options.script ?? SCRIPT, ...args],
    {
      encoding: "utf-8",
      maxBuffer: 64 * 1024 * 1024,
      timeout: options.timeout ?? 600_000,
      env,
    },
  );
  return {
    status: run.status,
    stdout: run.stdout ?? "",
    stderr: run.stderr ?? "",
    census: parseCensus(run.stdout ?? ""),
  };
}

export interface Precondition {
  check: string;
  detail: string;
}

/** Every check the run reports as precondition, in census order, with its detail. */
export function preconditionsOf(run: Run): Precondition[] {
  return CHECKS.filter((check) => run.census[check] === "precondition").map(
    (check) => ({
      check,
      detail:
        new RegExp(`^check ${check}: precondition: (.*)$`, "m").exec(
          run.stdout,
        )?.[1] ?? "<no detail>",
    }),
  );
}

const UNSENT_ADVISORY_READ =
  /^advisories endpoint unreadable for (\S+) \(states: [a-z]+\): fetch failed: /;

/**
 * Why a precondition on the delivered tarball is reported as not measured, or
 * null when it fails the test. One precondition qualifies, on a run that
 * sends no GH_TOKEN and whose read advisoryReadOf held on this machine
 * (`readHeld`): consumer-closure's GitHub advisories read failing to fetch.
 * With no GH_TOKEN the read is held or the case is skipped, never sent, so a
 * read refused with HTTP 403 or 429 fails the test like any other
 * precondition. The script's verdict is unchanged: the check is still a
 * precondition and the script still exits non-zero, so the release `review`
 * job, which sends GH_TOKEN, still blocks on it.
 */
export function notMeasuredReason(
  precondition: Precondition,
  env: Record<string, string | undefined>,
  readHeld = false,
): string | null {
  if (precondition.check !== "consumer-closure") return null;
  // The advisory fetch sends authorization only for a non-empty GH_TOKEN.
  if (env.GH_TOKEN) return null;
  const unsent = readHeld ? UNSENT_ADVISORY_READ.exec(precondition.detail) : null;
  if (unsent !== null) {
    return `with no GH_TOKEN the advisories read for ${unsent[1]} was held on this machine; set GH_TOKEN to measure it`;
  }
  return null;
}

/** A local port nothing listens on: bound, read and closed again. */
export async function closedPort(): Promise<number> {
  const server = net.createServer();
  const { port } = await startListening(server);
  await new Promise<void>((resolve) => { server.close(() => resolve()); });
  return port;
}

/**
 * Whether this node's fetch sends a request through `proxy` when started with
 * NODE_USE_ENV_PROXY=1, as the script's advisories read is. A node that
 * ignores it (Node 20) would send the read to api.github.com.
 */
export function fetchHonoursProxy(proxy: string): boolean {
  const probe = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      "try { await fetch('https://proxy-probe.invalid/'); } catch (e) { console.log(e.cause?.code ?? ''); }",
    ],
    {
      env: { PATH: process.env.PATH ?? "", NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: proxy },
      encoding: "utf-8",
      timeout: 30_000,
    },
  );
  return (probe.stdout ?? "").trim() === "ECONNREFUSED";
}

/**
 * How a review run sends its GitHub advisories read, and the variables
 * runReview adds for it. With GH_TOKEN set the read is sent with the token.
 * With none, the read is held on this machine: HTTPS_PROXY names a closed
 * local port, which the script's fetch child honours (it starts with
 * NODE_USE_ENV_PROXY=1), and NO_PROXY names the npm registry host, so npm
 * still reaches the registry. Unauthenticated reads share one per-address
 * rate limit, which repeated runs of these tests used up. Where the read can
 * be neither sent with a token nor held, it is not sent: the case that would
 * send it skips with `note`, which says why and names GH_TOKEN. That mode
 * carries no variables for runReview, so a case cannot run the review with it.
 * `honoursProxy` is the probe of this node's fetch.
 */
export type AdvisoryRead =
  | { mode: "authenticated"; env: Record<string, string> }
  | { mode: "held"; env: Record<string, string> }
  | { mode: "skip"; note: string };

const PROXY_VARIABLES = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"];

export async function advisoryReadOf(
  env: Record<string, string | undefined> = process.env,
  honoursProxy: (proxy: string) => boolean = fetchHonoursProxy,
): Promise<AdvisoryRead> {
  if (env.GH_TOKEN) return { mode: "authenticated", env: {} };
  const unheld = (reason: string): AdvisoryRead => ({
    mode: "skip",
    note: `not measured: ${reason}; with no GH_TOKEN the advisories read could only be sent without a token, so it is not sent; set GH_TOKEN to measure it`,
  });

  // A configured proxy is how npm reaches the registry here; exempting the
  // registry from a closed proxy would take that route away.
  const proxyVariable = PROXY_VARIABLES.find((name) => env[name]);
  if (proxyVariable !== undefined) {
    return unheld(`${proxyVariable} is set, and holding the read would route npm around that proxy`);
  }
  const config = spawnSync(
    "npm",
    ["config", "get", "registry", "proxy", "https-proxy"],
    { env, encoding: "utf-8", timeout: 60_000 },
  );
  if (config.status !== 0) {
    return unheld(`npm config get exited ${config.status}, so the registry host is unknown`);
  }
  const settings = new Map<string, string>();
  for (const line of (config.stdout ?? "").split("\n")) {
    const at = line.indexOf("=");
    if (at > 0) settings.set(line.slice(0, at), line.slice(at + 1).trim());
  }
  for (const key of ["proxy", "https-proxy"]) {
    const value = settings.get(key);
    if (value !== undefined && value !== "null" && value !== "") {
      return unheld(`npm config sets ${key}, and holding the read would route npm around that proxy`);
    }
  }
  let registryHost: string;
  try {
    registryHost = new URL(settings.get("registry") ?? "").hostname;
  } catch {
    return unheld("npm config get printed no registry URL");
  }

  const proxy = `http://127.0.0.1:${await closedPort()}`;
  if (!honoursProxy(proxy)) {
    return unheld("this node's fetch ignores HTTPS_PROXY");
  }
  return {
    mode: "held",
    env: {
      HTTPS_PROXY: proxy,
      https_proxy: proxy,
      NO_PROXY: registryHost,
      no_proxy: registryHost,
    },
  };
}

/**
 * The advisories list the stub answers each roster repository's read with:
 * one advisory, so the script's guard against an empty feed is met, naming a
 * package no install closure holds, so no own copy is in a vulnerable range.
 */
export const STUB_ADVISORIES = [
  {
    ghsa_id: "GHSA-0000-0000-0000",
    state: "published",
    vulnerabilities: [
      {
        package: { ecosystem: "npm", name: "release-review-stub-advisory-package" },
        vulnerable_version_range: "< 0.0.0",
      },
    ],
  },
];

export interface StubbedAdvisoryRead {
  /** Node options for runReview that put the stub in place. */
  nodeArgs: string[];
  /** The URLs the review sent to the stub, in order. */
  urlsRead(): string[];
}

/**
 * A review run whose GitHub advisories read is answered on this machine, with
 * no GH_TOKEN and no request to GitHub. The script is the real one; it starts
 * with an --import module whose resolve hook hands its `./child-env.mjs`
 * import a stand-in that re-exports the real module but for fetchChild. The
 * stand-in's fetch child logs the URL it is given and answers an
 * api.github.com security-advisories URL with HTTP 200 and `advisories`; any
 * other URL exits 1, which the script reports as a failed fetch. The
 * deprecation and registry reads still go to npm as before: npm's children
 * are not started through fetchChild, and startStandInRegistry is what
 * answers them on this machine.
 */
export function stubbedAdvisoryRead(
  advisories: unknown[] = STUB_ADVISORIES,
): StubbedAdvisoryRead {
  const dir = fs.mkdtempSync(path.join(tmpRoot, "advisory-stub-"));
  const log = path.join(dir, "urls.log");
  fs.writeFileSync(log, "");
  const answer = JSON.stringify({ status: 200, text: JSON.stringify(advisories) });
  const program = [
    'const url = process.env.REVIEW_GET_URL ?? "";',
    `require("fs").appendFileSync(${JSON.stringify(log)}, url + "\\n");`,
    'if (!url.startsWith("https://api.github.com/repos/") || !url.includes("/security-advisories?")) {',
    '  console.error("advisory stub: not an advisories URL: " + url);',
    "  process.exit(1);",
    "}",
    `console.log(${JSON.stringify(answer)});`,
  ].join("\n");

  const realChildEnv = pathToFileURL(CHILD_ENV_MODULE).href;
  const standIn = path.join(dir, "child-env.mjs");
  fs.writeFileSync(
    standIn,
    [
      `import { childEnv } from ${JSON.stringify(realChildEnv)};`,
      `export * from ${JSON.stringify(realChildEnv)};`,
      `const PROGRAM = ${JSON.stringify(program)};`,
      "export function fetchChild(url) {",
      '  return { command: process.execPath, args: ["-e", PROGRAM], env: childEnv({ REVIEW_GET_URL: url }) };',
      "}",
      "",
    ].join("\n"),
  );

  // Node resolves the main script through its real path.
  const redirect = [
    `const SCRIPT_URL = ${JSON.stringify(pathToFileURL(fs.realpathSync(SCRIPT)).href)};`,
    `const STAND_IN_URL = ${JSON.stringify(pathToFileURL(standIn).href)};`,
    "const redirect = (specifier, context) =>",
    '  specifier === "./child-env.mjs" && context.parentURL === SCRIPT_URL',
    "    ? { url: STAND_IN_URL, shortCircuit: true }",
    "    : null;",
  ].join("\n");
  const hooks = path.join(dir, "hooks.mjs");
  fs.writeFileSync(
    hooks,
    `${redirect}\nexport async function resolve(specifier, context, next) {\n  return redirect(specifier, context) ?? next(specifier, context);\n}\n`,
  );
  // registerHooks runs in the loading thread (Node 22.15 and later);
  // register, which Node 20 has, runs the hooks module off-thread.
  const register = path.join(dir, "register.mjs");
  fs.writeFileSync(
    register,
    [
      'import * as nodeModule from "node:module";',
      redirect,
      'if (typeof nodeModule.registerHooks === "function") {',
      "  nodeModule.registerHooks({ resolve: (specifier, context, next) => redirect(specifier, context) ?? next(specifier, context) });",
      "} else {",
      `  nodeModule.register(${JSON.stringify(pathToFileURL(hooks).href)});`,
      "}",
      "",
    ].join("\n"),
  );

  return {
    nodeArgs: ["--import", pathToFileURL(register).href],
    urlsRead: () => fs.readFileSync(log, "utf-8").split("\n").filter((line) => line !== ""),
  };
}

// ---------------------------------------------------------------------------
// The stand-in registry: what npm asks, answered on this machine
// ---------------------------------------------------------------------------

/** The package `npm view <name> maintainers` is compared against (own-package-pins.mjs). */
const REFERENCE_PACKAGE = "hackmyagent";
const OWN_SCOPES = ["@opena2a/", "@nanomind/"];

/**
 * The maintainers the stand-in lists. The reference package and every package
 * under an own scope share one; every other package has another, so a
 * non-exact specifier on typescript or vitest reads as not own. The names are
 * the stand-in's: who can publish a real package is read by the release
 * `review` job, from the registry.
 */
const OWN_MAINTAINER = { name: "stand-in-own-maintainer" };
const OTHER_MAINTAINER = { name: "stand-in-other-maintainer" };

/**
 * The program of the stand-in registry's process. It answers a request whose
 * method and path are a key of routes.json in its folder with the file named
 * there, and any other request with HTTP 404. Each request is written to
 * served.log or refused.log as `METHOD url`. routes.json is read on every
 * request, so the test adds a route while the process runs. Nothing it
 * answers may be cached: every read of a later npm child reaches it again.
 * It ends when its standard input closes, so it does not outlive the test
 * process. A refused bind ends it at once with the system's error on stderr.
 */
const STAND_IN_REGISTRY_PROGRAM = String.raw`
const fs = require("fs");
const http = require("http");
const path = require("path");
const dir = process.argv[2];
const note = (file, line) => fs.appendFileSync(path.join(dir, file), line + "\n");
const server = http.createServer((req, res) => {
  req.resume();
  req.on("end", () => {
    const asked = req.method + " " + req.url;
    let route;
    try {
      const routes = JSON.parse(fs.readFileSync(path.join(dir, "routes.json"), "utf-8"));
      route = routes[req.method + " " + req.url.split("?")[0].replace(/%2F/g, "%2f")];
    } catch (err) {
      route = undefined;
    }
    if (route === undefined) {
      note("refused.log", asked);
      res.writeHead(404, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ error: "not found: the stand-in registry does not answer " + asked }));
      return;
    }
    note("served.log", asked);
    res.writeHead(200, { "content-type": route.type, "cache-control": "no-store" });
    res.end(fs.readFileSync(path.join(dir, route.file)));
  });
});
server.once("error", (err) => {
  console.error(String(err));
  process.exit(1);
});
server.listen(0, "127.0.0.1", () => console.log("listening " + server.address().port));
process.stdin.on("end", () => process.exit(0)).resume();
`;

interface Manifest {
  name: string;
  version: string;
  [field: string]: unknown;
}

function manifestOf(dir: string): Manifest {
  return JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf-8")) as Manifest;
}

/** The folder node resolves `name` to from the package in `from`, or null. */
function installedFolder(from: string, name: string): string | null {
  const top = path.join(REPO_ROOT, "node_modules");
  for (let dir = from; ; dir = path.dirname(dir)) {
    const candidate = path.join(dir, "node_modules", name);
    if (fs.existsSync(path.join(candidate, "package.json"))) return candidate;
    if (dir === REPO_ROOT || !dir.startsWith(top)) return null;
  }
}

const names = (section: unknown): string[] =>
  section !== null && typeof section === "object" ? Object.keys(section) : [];

/**
 * The folders under this checkout's node_modules that a fresh install of the
 * delivered package reads: its dependencies and optionalDependencies, and
 * theirs in turn, peers included. A name that is not installed here (an
 * optional one) is left out; npm asking for it is then a refused request.
 */
function runtimeClosure(): string[] {
  const root = manifestOf(REPO_ROOT);
  const found = new Set<string>();
  const walk = (from: string, wanted: string[]): void => {
    for (const name of wanted) {
      const dir = installedFolder(from, name);
      if (dir === null || found.has(dir)) continue;
      found.add(dir);
      const manifest = manifestOf(dir);
      walk(dir, [
        ...names(manifest.dependencies),
        ...names(manifest.optionalDependencies),
        ...names(manifest.peerDependencies),
      ]);
    }
  };
  walk(REPO_ROOT, [...names(root.dependencies), ...names(root.optionalDependencies)]);
  return [...found].sort();
}

/** The regular files of an installed package, as paths relative to it, sorted; nested installs left out. */
function packageFiles(dir: string, rel = ""): string[] {
  const files: string[] = [];
  for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
    const child = rel === "" ? entry.name : `${rel}/${entry.name}`;
    if (entry.isDirectory()) {
      if (entry.name !== "node_modules") files.push(...packageFiles(dir, child));
    } else if (entry.isFile()) {
      files.push(child);
    }
  }
  return files.sort();
}

/**
 * A registry tarball, every member under `package/`. A name past the 100
 * bytes of a ustar name field is split at a slash into the prefix field; one
 * that does not fit that way throws, naming the member.
 */
function registryTarball(members: [name: string, content: Buffer, mode: number][]): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, content, mode] of members) {
    const full = Buffer.from(`package/${name}`, "utf-8");
    let header: Buffer | null = null;
    if (full.length <= 100) {
      header = ustarHeader(full, content.length, { mode });
    } else {
      for (let at = full.indexOf(0x2f); at !== -1 && header === null; at = full.indexOf(0x2f, at + 1)) {
        if (at > 155 || full.length - at - 1 > 100) continue;
        header = ustarHeader(full.subarray(at + 1), content.length, { mode, prefix: full.subarray(0, at) });
      }
    }
    if (header === null) throw new Error(`a member name too long for a ustar header: package/${name}`);
    blocks.push(header, content);
    const pad = (512 - (content.length % 512)) % 512;
    if (pad) blocks.push(Buffer.alloc(pad, 0));
  }
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

/** Versions in descending order: numeric parts first, a version with a prerelease below one without. */
function newestFirst(a: string, b: string): number {
  const parts = (version: string) => version.split(/[-+]/)[0].split(".").map(Number);
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (y[i] ?? 0) - (x[i] ?? 0);
  return Number(a.includes("-")) - Number(b.includes("-"));
}

export interface StandInRegistry {
  /** The registry URL npm is pointed at. */
  url: string;
  /** The npm configuration that sends an npm child to the stand-in and nowhere else. */
  env: Record<string, string>;
  /**
   * Adds `version` of `name` to what the stand-in answers, marked deprecated
   * with `message`: a package of one file, its package.json, with no
   * dependencies.
   */
  publishDeprecated(name: string, version: string, message: string): void;
  /** Every request the stand-in answered so far, as `METHOD url`, in order. */
  urlsServed(): string[];
  /** The requests answered with 404 since the last call, as `METHOD url`. */
  takeRefused(): string[];
  /** Ends the stand-in's process. */
  stop(): Promise<void>;
}

let standInRegistry: StandInRegistry | null = null;

/**
 * Starts the one registry the review tests read, on 127.0.0.1 in a process of
 * its own: runReview blocks this process until the review exits, so nothing
 * here could answer while npm asks. From then on runReview points npm at it.
 *
 * It answers what a review of the fixtures and of the delivered tree asks:
 *
 * - `GET /-/ping`, for `npm ping`;
 * - `POST /-/npm/v1/security/advisories/bulk`, for `npm audit`, with no
 *   advisory;
 * - the packument of each package a fresh install of the delivered package
 *   reads (runtimeClosure) and the tarball of each, both built from the copy
 *   in this checkout's node_modules, so real npm resolves and installs them;
 * - the packument, and no tarball, of every other dependency package.json
 *   declares, of the reference package and of the delivered package itself,
 *   for `npm view`: maintainers, versions, repository.url, deprecated.
 *
 * Every packument lists the installed version only, and maintainers that are
 * the stand-in's own. No version is deprecated until publishDeprecated names
 * one. Any other request is answered 404 and kept for takeRefused, so a
 * registry read nobody gave the stand-in an answer for fails the test that
 * made it, by its URL.
 *
 * The variables: `npm_config_registry`; `npm_config_noproxy`, so a proxy of
 * this machine is not asked for 127.0.0.1; and `npm_config_update_notifier`,
 * because npm's own check for a newer npm is a registry read no test owns.
 */
export async function startStandInRegistry(): Promise<StandInRegistry> {
  const dir = fs.mkdtempSync(path.join(tmpRoot, "stand-in-registry-"));
  const program = path.join(dir, "registry.cjs");
  fs.writeFileSync(program, STAND_IN_REGISTRY_PROGRAM);
  fs.writeFileSync(path.join(dir, "routes.json"), "{}");
  fs.writeFileSync(path.join(dir, "served.log"), "");
  fs.writeFileSync(path.join(dir, "refused.log"), "");

  const child = spawn(process.execPath, [program, dir], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { PATH: process.env.PATH ?? "" },
  });
  const exited = new Promise<void>((resolve) => { child.once("exit", () => resolve()); });
  const port = await new Promise<number>((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    child.stderr.setEncoding("utf-8").on("data", (chunk: string) => { stderr += chunk; });
    child.stdout.setEncoding("utf-8").on("data", (chunk: string) => {
      stdout += chunk;
      const listening = /^listening (\d+)$/m.exec(stdout);
      if (listening !== null) resolve(Number(listening[1]));
    });
    child.once("error", reject);
    child.once("exit", (status) => reject(new Error(`the stand-in registry exited ${status}: ${stderr.trim()}`)));
  });
  const url = `http://127.0.0.1:${port}`;

  // What the stand-in answers: routes.json, and one file per answer.
  const routes: Record<string, { type: string; file: string }> = {};
  const packuments = new Map<string, { file: string; versions: Record<string, Manifest> }>();
  let files = 0;
  const answer = (route: string, type: string, body: Buffer | string): string => {
    const file = routes[route]?.file ?? `answer-${files++}`;
    fs.writeFileSync(path.join(dir, file), body);
    routes[route] = { type, file };
    fs.writeFileSync(path.join(dir, "routes.json"), JSON.stringify(routes, null, 2));
    return file;
  };
  const publish = (manifest: Manifest, tarball: Buffer | null): void => {
    const { name, version } = manifest;
    const tarballPath = `/${name}/-/${name.replace(/^.*\//, "")}-${version}.tgz`;
    // A packument with no tarball behind it still names one: npm asking for
    // it is a refused request.
    const dist: Record<string, string> = { tarball: `${url}${tarballPath}` };
    if (tarball !== null) {
      dist.integrity = `sha512-${crypto.createHash("sha512").update(tarball).digest("base64")}`;
      answer(`GET ${tarballPath}`, "application/octet-stream", tarball);
    }
    const known = packuments.get(name) ?? { file: "", versions: {} };
    known.versions[version] = { ...manifest, dist };
    packuments.set(name, known);
    const own = name === REFERENCE_PACKAGE || OWN_SCOPES.some((scope) => name.startsWith(scope));
    known.file = answer(
      `GET /${name.replace("/", "%2f")}`,
      "application/json",
      JSON.stringify({
        name,
        "dist-tags": { latest: Object.keys(known.versions).sort(newestFirst)[0] },
        versions: known.versions,
        maintainers: [own ? OWN_MAINTAINER : OTHER_MAINTAINER],
      }),
    );
  };

  answer("GET /-/ping", "application/json", "{}");
  answer("POST /-/npm/v1/security/advisories/bulk", "application/json", "{}");
  for (const folder of runtimeClosure()) {
    publish(
      manifestOf(folder),
      registryTarball(
        packageFiles(folder).map((rel) => [
          rel,
          fs.readFileSync(path.join(folder, rel)),
          fs.statSync(path.join(folder, rel)).mode & 0o111 ? 0o755 : 0o644,
        ]),
      ),
    );
  }
  const root = manifestOf(REPO_ROOT);
  const viewed = new Set([
    REFERENCE_PACKAGE,
    ...["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"].flatMap((section) =>
      names(root[section]),
    ),
  ]);
  for (const name of viewed) {
    const folder = installedFolder(REPO_ROOT, name);
    if (folder !== null && !packuments.has(name)) publish(manifestOf(folder), null);
  }
  publish(root, null);

  const lines = (file: string): string[] =>
    fs.readFileSync(path.join(dir, file), "utf-8").split("\n").filter((line) => line !== "");
  let refusedRead = 0;
  const registry: StandInRegistry = {
    url,
    env: {
      npm_config_registry: `${url}/`,
      npm_config_noproxy: "127.0.0.1",
      npm_config_update_notifier: "false",
    },
    publishDeprecated(name, version, message) {
      const manifest: Manifest = { name, version, deprecated: message };
      const packed = Buffer.from(JSON.stringify({ name, version }, null, 2) + "\n", "utf-8");
      publish(manifest, registryTarball([["package.json", packed, 0o644]]));
    },
    urlsServed: () => lines("served.log"),
    takeRefused() {
      const refused = lines("refused.log");
      const fresh = refused.slice(refusedRead);
      refusedRead = refused.length;
      return fresh;
    },
    async stop() {
      if (standInRegistry === registry) standInRegistry = null;
      child.kill();
      await exited;
    },
  };
  standInRegistry = registry;
  return registry;
}

/**
 * The deprecated-dependency case's judgment of its run: the script exits
 * non-zero, consumer-closure is a fail, the output names `dependency`
 * ("name@version") as deprecated, and the result line lists consumer-closure
 * as failing. The script keeps a deprecation it found when the advisories
 * read after it fails, so no precondition is accepted here, with or without
 * GH_TOKEN.
 */
export function expectDeprecatedDependencyCaught(
  run: Run,
  dependency: string,
): void {
  expect(run.status, "exit status").not.toBe(0);
  const precondition = preconditionsOf(run).find(
    ({ check }) => check === "consumer-closure",
  );
  expect(
    run.census["consumer-closure"],
    precondition === undefined
      ? "consumer-closure"
      : `consumer-closure precondition: ${precondition.detail}`,
  ).toBe("fail");
  expect(run.stdout, "deprecated version named").toContain(
    `${dependency} is deprecated`,
  );
  expect(run.stdout, "consumer-closure listed as failing").toMatch(
    /failing: .*consumer-closure/,
  );
}

export function expectSingleFailure(run: Run, check: string) {
  expect(run.status).not.toBe(0);
  const failing = CHECKS.filter((name) => run.census[name] === "fail");
  expect(failing).toEqual([check]);
  expect(run.stdout).toContain(`failing: ${check}`);
}

/**
 * A copy of the script rooted in a scratch directory, so its
 * node_modules/.bin scanner resolution is under the test's control. `env`
 * strips every node_modules/.bin entry off PATH (npm run puts this repo's on
 * PATH, which would hand the copy the real scanner as a fallback) while
 * keeping the system directories tar and npm live in.
 */
export function relocatedScript(binStub?: { source: string }): {
  script: string;
  env: Record<string, string>;
} {
  const root = fs.mkdtempSync(path.join(tmpRoot, "relocated-"));
  fs.mkdirSync(path.join(root, "scripts"));
  fs.copyFileSync(
    SCRIPT,
    path.join(root, "scripts", "release-artifact-review.mjs"),
  );
  fs.copyFileSync(CHILD_ENV_MODULE, path.join(root, "scripts", "child-env.mjs"));
  fs.copyFileSync(
    RETRACTED_CLAIMS_MODULE,
    path.join(root, "scripts", "retracted-claims.mjs"),
  );
  fs.copyFileSync(
    OWN_PACKAGE_PINS_MODULE,
    path.join(root, "scripts", "own-package-pins.mjs"),
  );
  if (binStub) {
    const binDir = path.join(root, "node_modules", ".bin");
    fs.mkdirSync(binDir, { recursive: true });
    const stub = path.join(binDir, "hackmyagent");
    fs.writeFileSync(stub, binStub.source);
    fs.chmodSync(stub, 0o755);
  }
  // Also drop any directory that holds a scanner executable (a global install on a
  // developer machine): the relocated copy must see NO scanner unless the test plants one.
  // node and npm stay reachable through a private bin dir placed first: the
  // directory that holds a global scanner is often the one that holds node.
  const toolBin = path.join(root, "tool-bin");
  fs.mkdirSync(toolBin);
  fs.symlinkSync(process.execPath, path.join(toolBin, "node"));
  const npmPath = spawnSync("which", ["npm"], {
    encoding: "utf-8",
  }).stdout?.trim();
  if (npmPath) fs.symlinkSync(npmPath, path.join(toolBin, "npm"));
  const systemPath = [
    toolBin,
    ...(process.env.PATH ?? "")
      .split(path.delimiter)
      .filter(
        (dir) =>
          !dir.includes("node_modules") &&
          !fs.existsSync(path.join(dir, "hackmyagent")),
      ),
  ].join(path.delimiter);
  return {
    script: path.join(root, "scripts", "release-artifact-review.mjs"),
    env: { PATH: systemPath },
  };
}

/** A stub scanner that honours `secure --format json` but reports nothing. */
export const BLIND_SCANNER = [
  "#!/usr/bin/env node",
  "if (process.argv.includes('--version')) { console.log('9.9.9'); process.exit(0); }",
  "console.log(JSON.stringify({ findings: [] }));",
  "process.exit(0);",
  "",
].join("\n");

/**
 * How a ustar member is written: its type flag ("0" a regular file, "2" a
 * symbolic link, "6" a FIFO), its permission bits and, for a link, its target.
 */
export interface UstarMember {
  type?: string;
  mode?: number;
  linkname?: string;
  /** The ustar prefix field: the folders a name past 100 bytes starts with. */
  prefix?: Buffer;
}

function ustarHeader(name: string | Buffer, size: number, member: UstarMember = {}): Buffer {
  const header = Buffer.alloc(512, 0);
  if (typeof name === "string") header.write(name, 0, 100, "utf-8");
  else name.copy(header, 0, 0, 100);
  header.write((member.mode ?? 0o755).toString(8).padStart(7, "0") + "\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(size.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.write("        ", 148, 8, "ascii"); // checksum field counted as spaces
  header.write(member.type ?? "0", 156, 1, "ascii");
  if (member.linkname !== undefined) header.write(member.linkname, 157, 100, "utf-8");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  if (member.prefix !== undefined) member.prefix.copy(header, 345, 0, 155);
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return header;
}

/** A ustar .tgz whose member names are written verbatim — `..` included. */
export function buildUstarTgz(name: string, files: Record<string, string>): string {
  return buildUstarTgzEntries(name, Object.entries(files));
}

/**
 * buildUstarTgz with each member name given as text or as raw bytes, so a name
 * need not be valid UTF-8, and optionally how the member is written.
 */
export function buildUstarTgzEntries(
  name: string,
  members: [string | Buffer, string, UstarMember?][],
): string {
  const blocks: Buffer[] = [];
  for (const [entry, content, member] of members) {
    const body = Buffer.from(content, "utf-8");
    blocks.push(ustarHeader(entry, body.length, member), body);
    const pad = (512 - (body.length % 512)) % 512;
    if (pad) blocks.push(Buffer.alloc(pad, 0));
  }
  blocks.push(Buffer.alloc(1024, 0));
  const tarball = path.join(tmpRoot, name);
  fs.writeFileSync(tarball, zlib.gzipSync(Buffer.concat(blocks)));
  return tarball;
}
