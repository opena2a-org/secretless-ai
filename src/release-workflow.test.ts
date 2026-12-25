import { describe, it, expect } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * The release path in .github/workflows/release.yml, and the install-config
 * guard on every job that runs `npm ci`.
 *
 * Why this file exists. The old release.yml was one job that held
 * `contents: write` and `id-token: write` together, checked out the tree,
 * built, tested and published from it, and then verified attestations on the
 * BARE package name — which reads whatever `latest` is, not what this run
 * published. Nothing reviewed the bytes npm would actually ship.
 *
 * The split under test: `build` packs the tarball and records its digest;
 * `review` runs scripts/release-artifact-review.mjs over those exact bytes;
 * `publish` — the only job with `id-token: write`, with no checkout —
 * publishes the reviewed tarball and verifies the VERSIONED package's
 * provenance and integrity against the recorded digest; the GitHub release
 * runs in its own job with `contents: write` and no id-token.
 *
 * The same indent-walk reading as src/ci-gate.test.ts: no YAML dependency,
 * comments stripped before any substring assertion.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const RELEASE = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'release.yml'), 'utf-8');
const CI = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf-8');

/** The guard command AC4 fixes, verbatim. */
const GUARD_GREP = String.raw`git ls-files | grep -E '(^|/)(\.npmrc|\.yarnrc(\.yml)?|\.pnpmfile\.cjs|\.envrc)$'`;

/**
 * Git's repository-discovery variables. A git hook runs this suite with
 * GIT_DIR exported for the repository the hook runs for (often with
 * GIT_INDEX_FILE and GIT_WORK_TREE), and git honours them over the working
 * directory: `git init` in a scratch directory re-initialises THAT repository,
 * and `git add` there stages the scratch files into its index. Measured on
 * 2026-10-06: one hook run left `index.js` and `packages/app/.envrc` staged in
 * the worktree under test, and the two "delivered tree" cases below then failed
 * on a tree the suite itself had dirtied. Every git call here drops the variables.
 */
const GIT_DISCOVERY_VARS = [
  'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR',
  'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_PREFIX',
];

function withoutGitDiscovery(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...base };
  for (const name of GIT_DISCOVERY_VARS) delete env[name];
  return env;
}

function git(args: string[], cwd: string, base?: NodeJS.ProcessEnv) {
  return spawnSync('git', args, { cwd, encoding: 'utf-8', env: withoutGitDiscovery(base) });
}

function bash(script: string, cwd: string) {
  return spawnSync('bash', ['-c', script], { cwd, encoding: 'utf-8', env: withoutGitDiscovery() });
}

// ---------------------------------------------------------------------------
// Indent-walk helpers
// ---------------------------------------------------------------------------

function stripComments(block: string): string {
  return block
    .split('\n')
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
}

function topLevelBlock(workflow: string, key: string): string {
  const lines = workflow.split('\n');
  const start = lines.findIndex((line) => line === `${key}:` || line.startsWith(`${key}:`));
  expect(start, `workflow has no top-level "${key}:"`).toBeGreaterThanOrEqual(0);
  let end = start + 1;
  while (end < lines.length && (lines[end].trim() === '' || /^\s/.test(lines[end]))) end += 1;
  return lines.slice(start, end).join('\n');
}

function jobIds(workflow: string): string[] {
  return stripComments(topLevelBlock(workflow, 'jobs'))
    .split('\n')
    .map((line) => /^ {2}([A-Za-z][A-Za-z0-9_-]*):/.exec(line))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => m[1]);
}

function jobBlock(workflow: string, jobId: string): string {
  const lines = topLevelBlock(workflow, 'jobs').split('\n');
  const start = lines.findIndex((line) => line === `  ${jobId}:`);
  expect(start, `workflow has no job "${jobId}"`).toBeGreaterThanOrEqual(0);
  let end = start + 1;
  while (end < lines.length && (lines[end].trim() === '' || /^ {3,}/.test(lines[end]))) end += 1;
  return stripComments(lines.slice(start, end).join('\n'));
}

/** The entries under a job's `permissions:` key, e.g. ["contents: read"]. */
function jobPermissions(job: string): string[] {
  const lines = job.split('\n');
  const start = lines.findIndex((line) => line === '    permissions:');
  if (start === -1) return [];
  const entries: string[] = [];
  for (let i = start + 1; i < lines.length && /^ {6}\S/.test(lines[i]); i += 1) {
    entries.push(lines[i].trim());
  }
  return entries;
}

/** A job's steps, one block per `- ` item under `steps:`. */
function stepBlocks(job: string): string[] {
  const lines = job.split('\n');
  const start = lines.findIndex((line) => line === '    steps:');
  expect(start, 'job has no steps:').toBeGreaterThanOrEqual(0);
  const steps: string[] = [];
  let current: string[] | null = null;
  for (const line of lines.slice(start + 1)) {
    if (/^ {6}- /.test(line)) {
      if (current !== null) steps.push(current.join('\n'));
      current = [line];
    } else if (current !== null) {
      current.push(line);
    }
  }
  if (current !== null) steps.push(current.join('\n'));
  return steps;
}

/** The script body of the guard step (its `run: |` block), dedented. */
function guardScript(job: string): string {
  const step = stepBlocks(job).find((block) => block.includes(GUARD_GREP));
  expect(step, 'job has no guard step').toBeDefined();
  const lines = step!.split('\n');
  const runIndex = lines.findIndex((line) => /^ {8}run: \|$/.test(line));
  expect(runIndex, 'guard step is not a run: | block').toBeGreaterThanOrEqual(0);
  return lines
    .slice(runIndex + 1)
    .filter((line) => line.trim() !== '')
    .map((line) => line.slice(10))
    .join('\n');
}

// ---------------------------------------------------------------------------
// SLS-06.AC1 — the split release path
// ---------------------------------------------------------------------------

describe('release.yml is split into build, tarball review and publish', () => {
  it('SLS-06.AC1 still triggers on v* tag pushes only', () => {
    const on = stripComments(topLevelBlock(RELEASE, 'on'));
    expect(on).toContain('push:');
    expect(on).toContain('tags:');
    expect(on).toMatch(/^ {6}- 'v\*'$/m);
    expect(on).not.toContain('branches:');
  });

  it('SLS-06.AC1 the top level grants neither contents: write nor id-token: write', () => {
    const permissions = stripComments(topLevelBlock(RELEASE, 'permissions'));
    expect(permissions).toContain('contents: read');
    expect(permissions).not.toContain('contents: write');
    expect(permissions).not.toContain('id-token');
  });

  it('SLS-06.AC1 the jobs are build, review, publish and a release job, joined by needs in that order', () => {
    expect(jobIds(RELEASE)).toEqual(['build', 'review', 'publish', 'github-release']);
    expect(jobBlock(RELEASE, 'review')).toMatch(/^ {4}needs: build$/m);
    expect(jobBlock(RELEASE, 'publish')).toMatch(/^ {4}needs: review$/m);
    expect(jobBlock(RELEASE, 'github-release')).toMatch(/^ {4}needs: publish$/m);
  });

  it('SLS-06.AC1 build has contents: read only, installs with --ignore-scripts, builds, tests, packs, records the sha256 and uploads the tarball', () => {
    const build = jobBlock(RELEASE, 'build');
    expect(jobPermissions(build)).toEqual(['contents: read']);
    expect(build).toContain('- run: npm ci --ignore-scripts');
    expect(build).toContain('- run: npm run build');
    expect(build).toContain('- run: npm test');
    expect(build).toContain('npm pack --pack-destination');
    expect(build).toContain('tarball-sha256=${sha256}');
    expect(build).toContain('>> "$GITHUB_OUTPUT"');
    expect(build).toMatch(/^ {6}tarball-sha256: \$\{\{ steps\.pack\.outputs\.tarball-sha256 \}\}$/m);
    expect(build).toContain('uses: actions/upload-artifact@v4');
  });

  it('SLS-06.AC1 review downloads the artifact and fails on a non-zero exit of the review script', () => {
    const review = jobBlock(RELEASE, 'review');
    expect(review).toContain('uses: actions/download-artifact@v4');
    expect(review).toContain(
      'run: node scripts/release-artifact-review.mjs --tarball "$TARBALL" --advisory-states published',
    );
    // Nothing swallows the exit code: a non-zero exit of any step fails the job.
    expect(review).not.toContain('continue-on-error');
    expect(review).not.toContain('|| true');
    // And the bytes reviewed are the bytes built: the digest is confirmed first.
    expect(review.indexOf('sha256sum')).toBeGreaterThanOrEqual(0);
    expect(review.indexOf('sha256sum')).toBeLessThan(review.indexOf('release-artifact-review.mjs'));
  });

  it('SLS-06.AC1 review installs with npm ci --ignore-scripts before the script and hands it the job token', () => {
    const review = jobBlock(RELEASE, 'review');
    // The scanner the credential-scan check resolves (node_modules/.bin first)
    // comes from the committed lockfile, installed without lifecycle scripts.
    expect(review).toContain('- run: npm ci --ignore-scripts');
    expect(review.indexOf('npm ci --ignore-scripts')).toBeLessThan(review.indexOf('release-artifact-review.mjs'));
    // The script step itself carries GH_TOKEN for the advisory reads.
    const scriptStep = stepBlocks(review).find((step) => step.includes('release-artifact-review.mjs'));
    expect(scriptStep, 'review has no script step').toBeDefined();
    expect(scriptStep!).toContain('GH_TOKEN: ${{ github.token }}');
  });

  it('SLS-06.AC1 publish holds id-token: write and nothing else, and never checks out a tree', () => {
    const publish = jobBlock(RELEASE, 'publish');
    expect(jobPermissions(publish)).toEqual(['id-token: write']);
    expect(publish).not.toContain('actions/checkout');
    expect(publish).toContain('run: npm publish "$TARBALL" --provenance --access public');
  });

  it('SLS-06.AC1 no job other than publish carries id-token: write', () => {
    for (const jobId of jobIds(RELEASE)) {
      const permissions = jobPermissions(jobBlock(RELEASE, jobId));
      if (jobId === 'publish') {
        expect(permissions).toContain('id-token: write');
      } else {
        expect(permissions.join('\n')).not.toContain('id-token');
      }
    }
    // ci.yml grants no id-token anywhere either.
    expect(stripComments(CI)).not.toContain('id-token');
  });

  it('SLS-06.AC1 the post-publish verification is versioned and compares predicateType and dist.integrity with the recorded digest', () => {
    const publish = jobBlock(RELEASE, 'publish');
    const verify = stepBlocks(publish).find((step) => step.includes('dist.attestations'));
    expect(verify, 'publish has no attestation verify step').toBeDefined();

    // After publish, not before.
    expect(publish.indexOf('npm publish')).toBeLessThan(publish.indexOf('dist.attestations'));

    // Versioned, never the bare package name: `npm view secretless-ai` reads
    // whatever `latest` is, which is not necessarily what this run published.
    expect(verify!).toContain('npm view "secretless-ai@${version}" dist.attestations');
    expect(verify!).toContain('npm view "secretless-ai@${version}" dist.integrity');
    expect(RELEASE).not.toMatch(/npm view "secretless-ai" /);

    expect(verify!).toContain('https://slsa.dev/provenance/v1');
    // The integrity read from the registry is compared against the digest
    // recorded at build time: same bytes end to end.
    expect(verify!).toContain('EXPECTED_SHA256: ${{ needs.review.outputs.tarball-sha256 }}');
    expect(verify!).toContain('sha512-');
  });

  it('SLS-06.AC1 the GitHub release runs in its own job with contents: write and no id-token', () => {
    const release = jobBlock(RELEASE, 'github-release');
    expect(jobPermissions(release)).toEqual(['contents: write']);
    expect(release).toContain('uses: softprops/action-gh-release@v2');
    expect(release).not.toContain('id-token');
    // And in a job of its own means: not sharing a job with publish.
    expect(jobBlock(RELEASE, 'publish')).not.toContain('gh-release');
  });
});

// ---------------------------------------------------------------------------
// SLS-06.AC4 — the install-config guard on every npm ci job
// ---------------------------------------------------------------------------

describe('every job that runs npm ci guards against tracked install-config files first', () => {
  const npmCiJobs: Array<[string, string, string]> = [];
  for (const [file, workflow] of [
    ['ci.yml', CI],
    ['release.yml', RELEASE],
  ] as const) {
    for (const jobId of jobIds(workflow)) {
      const job = jobBlock(workflow, jobId);
      if (/npm ci/.test(job)) npmCiJobs.push([file, jobId, job]);
    }
  }

  it('SLS-06.AC4 the npm ci jobs are exactly the ones the guard must cover', () => {
    expect(npmCiJobs.map(([file, jobId]) => `${file}:${jobId}`)).toEqual([
      'ci.yml:gate',
      'ci.yml:build-and-test',
      'release.yml:build',
      'release.yml:review',
    ]);
  });

  it('SLS-06.AC4 each npm ci job runs the exact guard grep before its install step', () => {
    for (const [file, jobId, job] of npmCiJobs) {
      const label = `${file}:${jobId}`;
      const guardIndex = job.indexOf(GUARD_GREP);
      expect(guardIndex, `${label} has no guard step`).toBeGreaterThanOrEqual(0);
      expect(guardIndex, `${label} guards after installing`).toBeLessThan(job.indexOf('npm ci'));
      // The guard fails the job when the grep prints: grep-found enters the
      // `then` branch, and the branch exits 1.
      expect(guardScript(job)).toContain(`if ${GUARD_GREP}; then`);
      expect(guardScript(job)).toContain('exit 1');
    }
  });

  it('SLS-06.AC4 no guard step carries continue-on-error or an if:', () => {
    for (const [file, jobId, job] of npmCiJobs) {
      const guard = stepBlocks(job).find((step) => step.includes(GUARD_GREP));
      expect(guard, `${file}:${jobId} has no guard step`).toBeDefined();
      expect(guard!).not.toContain('continue-on-error');
      expect(guard!).not.toMatch(/^\s+if:/m);
    }
  });

  it('SLS-06.AC4 the release build job installs with npm ci --ignore-scripts', () => {
    expect(jobBlock(RELEASE, 'build')).toContain('- run: npm ci --ignore-scripts');
    expect(jobBlock(RELEASE, 'review')).toContain('- run: npm ci --ignore-scripts');
  });

  it('SLS-06.AC4 on the delivered tree the guard grep prints nothing', () => {
    const run = bash(GUARD_GREP, REPO_ROOT);
    expect(run.stdout).toBe('');
    // grep exits 1 on no match, which the guard's `if` reads as "clean".
    expect(run.status).toBe(1);
  });

  it('SLS-06.AC4 the committed guard script passes on the delivered tree and fails a tree with one tracked .npmrc', () => {
    const script = guardScript(jobBlock(RELEASE, 'build'));

    // Green: the delivered tree tracks no install-config file.
    const clean = bash(script, REPO_ROOT);
    expect(clean.status).toBe(0);

    // Red: a scratch repository with one tracked .npmrc. `git ls-files` reads
    // the index, so an added file is enough — no commit required.
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'npmrc-guard-'));
    git(['init', '--quiet'], scratch);
    fs.writeFileSync(path.join(scratch, '.npmrc'), 'registry=https://registry.evil.example/\n');
    fs.writeFileSync(path.join(scratch, 'index.js'), '\n');
    git(['add', '.npmrc', 'index.js'], scratch);

    const dirty = bash(script, scratch);
    expect(dirty.status).toBe(1);
    expect(dirty.stdout).toContain('.npmrc');

    // A nested one is caught too: the pattern anchors on (^|/).
    git(['rm', '--cached', '--quiet', '.npmrc'], scratch);
    fs.mkdirSync(path.join(scratch, 'packages', 'app'), { recursive: true });
    fs.writeFileSync(path.join(scratch, 'packages', 'app', '.envrc'), 'export X=1\n');
    git(['add', 'packages/app/.envrc'], scratch);
    const nested = bash(script, scratch);
    expect(nested.status).toBe(1);
    expect(nested.stdout).toContain('packages/app/.envrc');

    fs.rmSync(scratch, { recursive: true, force: true });
  });

  it('SLS-06.AC4 the scratch repository never stages into the index an inherited GIT_DIR names', () => {
    // A hook exports GIT_DIR for the repository it runs for. The scratch
    // commands run without it, so a bystander repository named that way stays
    // untouched and the scratch repository gets the file.
    const bystander = fs.mkdtempSync(path.join(os.tmpdir(), 'npmrc-guard-bystander-'));
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'npmrc-guard-'));
    try {
      expect(git(['init', '--quiet'], bystander).status).toBe(0);
      const inherited = { ...process.env, GIT_DIR: path.join(bystander, '.git') };
      expect(git(['init', '--quiet'], scratch, inherited).status).toBe(0);
      fs.writeFileSync(path.join(scratch, '.npmrc'), 'registry=https://registry.evil.example/\n');
      expect(git(['add', '.npmrc'], scratch, inherited).status).toBe(0);
      expect(git(['ls-files'], scratch).stdout).toBe('.npmrc\n');
      expect(git(['ls-files'], bystander).stdout).toBe('');
      expect(bash(GUARD_GREP, bystander).status).toBe(1);
    } finally {
      fs.rmSync(scratch, { recursive: true, force: true });
      fs.rmSync(bystander, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// The tarball handed to `npm publish` is named as a file path
// ---------------------------------------------------------------------------

/**
 * Why this block exists. `npm publish tarball/name.tgz` does not open a file:
 * a bare `directory/name` argument is read as a repository shorthand. Only an
 * argument that starts with `./` or `/` is read as a path. The publish job
 * named the tarball as `tarball/<name>`, so a release run would have stopped
 * at the publish step. The same variable feeds the digest check before the
 * publish and the provenance and integrity check after it, so all of them must
 * name the one file the publish step opens.
 */

/** The flags of `npm publish` that take the next word as their value. */
const PUBLISH_FLAGS_WITH_A_VALUE = ['--access', '--tag', '--registry', '--otp', '--workspace', '-w'];

/** The `NAME: value` entries directly under the `env:` key at the given indent. */
function envEntries(block: string, indent: number): Map<string, string> {
  const lines = block.split('\n');
  const entries = new Map<string, string>();
  const start = lines.findIndex((line) => line === `${' '.repeat(indent)}env:`);
  if (start === -1) return entries;
  const entry = new RegExp(`^ {${indent + 2}}([A-Za-z_][A-Za-z0-9_]*): *(.*)$`);
  for (let i = start + 1; i < lines.length; i += 1) {
    if (lines[i].trim() === '') continue;
    if (!lines[i].startsWith(' '.repeat(indent + 2))) break;
    const m = entry.exec(lines[i]);
    if (m !== null) entries.set(m[1], m[2].trim().replace(/^(['"])(.*)\1$/, '$2'));
  }
  return entries;
}

/** The positional words of every `npm publish` command in a step. */
function publishPositionals(step: string): string[] {
  const positionals: string[] = [];
  for (const line of step.split('\n')) {
    const at = line.indexOf('npm publish');
    if (at === -1) continue;
    const command = line.slice(at + 'npm publish'.length).split(/&&|\|\||[;|]/)[0];
    const words = command.trim().split(/\s+/).filter((word) => word !== '');
    for (let i = 0; i < words.length; i += 1) {
      if (PUBLISH_FLAGS_WITH_A_VALUE.includes(words[i])) {
        i += 1;
      } else if (!words[i].startsWith('-')) {
        positionals.push(words[i].replace(/^(['"])(.*)\1$/, '$2'));
      }
    }
  }
  return positionals;
}

/**
 * Every value `npm publish` is handed in a workflow, each with where it
 * stands. A literal argument is one value. An argument that is a variable is
 * every value that variable takes in the publishing job: in each step that
 * sets it, in the job's own `env:` and in the workflow's.
 */
function publishedPaths(workflow: string): Array<{ where: string; value: string }> {
  const found: Array<{ where: string; value: string }> = [];
  const workflowEnv = envEntries(stripComments(workflow), 0);
  for (const jobId of jobIds(workflow)) {
    const job = jobBlock(workflow, jobId);
    const steps = stepBlocks(job);
    for (const step of steps) {
      for (const word of publishPositionals(step)) {
        const variable = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(word);
        if (variable === null) {
          found.push({ where: `${jobId}: argument of npm publish`, value: word });
          continue;
        }
        const name = variable[1];
        const before = found.length;
        steps.forEach((other, index) => {
          const value = envEntries(other, 8).get(name);
          if (value !== undefined) found.push({ where: `${jobId}: step ${index + 1} env ${name}`, value });
        });
        const jobValue = envEntries(job, 4).get(name);
        if (jobValue !== undefined) found.push({ where: `${jobId}: job env ${name}`, value: jobValue });
        const workflowValue = workflowEnv.get(name);
        if (workflowValue !== undefined) found.push({ where: `workflow env ${name}`, value: workflowValue });
        // A variable no `env:` sets cannot be shown to be a path.
        if (found.length === before) found.push({ where: `${jobId}: ${name} is set by no env:`, value: word });
      }
    }
  }
  return found;
}

function notFilePaths(workflow: string): string[] {
  return publishedPaths(workflow)
    .filter(({ value }) => !value.startsWith('./') && !value.startsWith('/'))
    .map(({ where, value }) => `${where}: ${value}`);
}

describe('release.yml hands npm publish a file path, never a repository shorthand', () => {
  it('every value handed to npm publish starts with ./ or /', () => {
    const paths = publishedPaths(RELEASE);
    // The publish step and the two checks around it each set the variable.
    expect(paths.length).toBeGreaterThanOrEqual(3);
    expect(notFilePaths(RELEASE)).toEqual([]);
  });

  it('the digest, publish and verification steps of the publish job name the same file', () => {
    const values = publishedPaths(RELEASE).map(({ value }) => value);
    expect(new Set(values).size).toBe(1);
    expect(values[0]).toBe('./tarball/${{ needs.review.outputs.tarball-name }}');
  });

  it('the reading fails the workflow as it stood, with a bare tarball/<name>', () => {
    const before = RELEASE.split('TARBALL: ./tarball/').join('TARBALL: tarball/');
    expect(before).not.toBe(RELEASE);
    expect(notFilePaths(before)).toEqual([
      'publish: step 3 env TARBALL: tarball/${{ needs.review.outputs.tarball-name }}',
      'publish: step 4 env TARBALL: tarball/${{ needs.review.outputs.tarball-name }}',
      'publish: step 5 env TARBALL: tarball/${{ needs.review.outputs.tarball-name }}',
    ]);
  });

  it('the reading fails a literal argument, a job-level value and a variable nothing sets', () => {
    const literal = RELEASE.split('npm publish "$TARBALL"').join('npm publish tarball/x.tgz');
    expect(notFilePaths(literal)).toEqual(['publish: argument of npm publish: tarball/x.tgz']);

    const jobLevel = RELEASE.split('    needs: review\n').join('    needs: review\n    env:\n      TARBALL: tarball/x.tgz\n');
    expect(notFilePaths(jobLevel)).toEqual(['publish: job env TARBALL: tarball/x.tgz']);

    const unset = RELEASE.split('npm publish "$TARBALL"').join('npm publish "$OTHER"');
    expect(notFilePaths(unset)).toEqual(['publish: OTHER is set by no env:: $OTHER']);

    // An absolute path is a file path too.
    const absolute = RELEASE.split('npm publish "$TARBALL"').join('npm publish /tmp/x.tgz');
    expect(notFilePaths(absolute)).toEqual([]);
  });
});
