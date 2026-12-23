import { describe, it, expect, afterEach } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { CONNECT_USAGE, runConnect, type ConnectOptions } from './connect';
import { loadGrantConfig } from './grant-config';
import { EXIT_USAGE } from '../argv';

/**
 * `broker connect` on a grant file planted in a temporary folder with its key beside it. No
 * case reaches another machine: the hosts are example hosts or loopback, and the command makes
 * no request. Every key, and the user name and password of the one endpoint that carries them,
 * is made at run time.
 */

const FIRST = 'first';
const FIRST_GRANT = 'grant://first-db';
const ID = 'orders-idp';
const GRANT = 'grant://orders-db';
/** A mode no default would give, so a file that keeps it kept the grant file's own. */
const FILE_MODE = 0o640;

const dirs: string[] = [];
const servers: http.Server[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) await new Promise<void>((done) => s.close(() => done()));
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

interface Planted {
  dir: string;
  grantFile: string;
  keyFile: string;
}

/** A grant file that loads, with one provider and one binding, and its key. */
function plant(options: { writeKey?: boolean; text?: (root: Record<string, unknown>) => string } = {}): Planted {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'broker-connect-'));
  dirs.push(dir);
  const keyFile = path.join(dir, 'assertion.key');
  if (options.writeKey !== false) {
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    fs.writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  }
  const issuerKey = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string };
  const root = {
    version: 1,
    trust: {
      trustedIssuers: ['did:opena2a:authority:stand-in-issuer'],
      publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: Buffer.from(issuerKey.x, 'base64url').toString('hex') }],
    },
    // A relative keyFile: it resolves against the grant file's folder.
    assertion: { issuer: 'https://broker.example', keyId: 'broker-connect-key', keyFile: 'assertion.key' },
    providers: {
      [FIRST]: { mode: 'exchange', tokenEndpoint: 'https://first.example/token', clientId: 'first-client' },
    },
    bindings: [{
      grant: FIRST_GRANT,
      match: { trustClass: 'first:read', minTrustLevel: 2 },
      resolve: { mode: 'exchange', providerId: FIRST, scope: 'first.read', audience: 'https://first-api.example', ttlSeconds: 120 },
    }],
  };
  const grantFile = path.join(dir, 'grants.json');
  // Four spaces and no final newline: not the form connect writes.
  fs.writeFileSync(grantFile, options.text ? options.text(root) : JSON.stringify(root, null, 4));
  fs.chmodSync(grantFile, FILE_MODE);
  return { dir, grantFile, keyFile };
}

/** What a full command line gives. */
function flags(extra: Partial<ConnectOptions> = {}): ConnectOptions {
  return {
    tokenEndpoint: 'https://idp.example/oauth/token',
    clientId: 'broker-client',
    grant: GRANT,
    trustClass: 'orders:read',
    minTrustLevel: '3',
    oasbLevel: '>=L2',
    scope: 'orders.read',
    audience: 'https://orders-api.example',
    ttl: '300',
    ...extra,
  };
}

interface Ran {
  code: number;
  out: string[];
  err: string[];
}

async function connect(file: string, id: string, options: ConnectOptions): Promise<Ran> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runConnect(id, {
    ...options,
    grantFile: file,
    out: (l) => out.push(l),
    err: (l) => err.push(l),
  });
  return { code, out, err };
}

interface State {
  names: string[];
  bytes: Buffer | null;
  mode: number | null;
}

/** The names in the folder, and the grant file's bytes and mode where there is one. */
function stateOf(p: { dir: string; grantFile: string }): State {
  const there = fs.existsSync(p.grantFile);
  return {
    names: fs.readdirSync(p.dir).sort(),
    bytes: there ? fs.readFileSync(p.grantFile) : null,
    mode: there ? fs.statSync(p.grantFile).mode & 0o7777 : null,
  };
}

function expectUntouched(p: Planted, before: State): void {
  const after = stateOf(p);
  expect(after.names).toEqual(before.names);
  expect(after.mode).toBe(before.mode);
  expect(after.bytes !== null && before.bytes !== null && after.bytes.equals(before.bytes)).toBe(true);
}

/** Every file of the folder that the text names. */
function namedFilesOf(p: Planted, text: string): string[] {
  const found: string[] = [];
  let at = text.indexOf(p.dir + path.sep);
  while (at !== -1) {
    const rest = text.slice(at + p.dir.length + 1);
    found.push(/^[^\s:"',]*/.exec(rest)![0]);
    at = text.indexOf(p.dir + path.sep, at + 1);
  }
  return found;
}

type Root = {
  providers: Record<string, Record<string, unknown>>;
  bindings: Array<{ grant: string; match: Record<string, unknown>; resolve: Record<string, unknown> }>;
} & Record<string, unknown>;

const read = (file: string): Root => JSON.parse(fs.readFileSync(file, 'utf-8'));

/** A port on 127.0.0.1 that nothing listens on. */
function closedPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address() as net.AddressInfo;
      probe.close(() => resolve(port));
    });
  });
}

describe('broker connect: one provider and one binding, checked by the loader before the file is replaced', () => {
  it('writes one provider and one binding, and the file loads', async () => {
    const p = plant();
    const before = stateOf(p);
    const rootBefore = read(p.grantFile);
    const loadedBefore = await loadGrantConfig(p.grantFile, { readOnly: true });

    const ran = await connect(p.grantFile, ID, flags());

    expect(ran.err).toEqual([]);
    expect(ran.code).toBe(0);

    // The loader accepts the file, with one provider and one binding more.
    const loaded = await loadGrantConfig(p.grantFile, { readOnly: true });
    expect(loaded.providerCount).toBe(loadedBefore.providerCount + 1);
    expect(loaded.bindingCount).toBe(loadedBefore.bindingCount + 1);
    expect(loaded.tokenEndpoints.get(ID)).toBe('https://idp.example/oauth/token');
    expect(loaded.policy.bindingsFor(ID).map((b) => b.grant)).toEqual([GRANT]);

    // The new entries hold exactly the members asked for, the two numbers as numbers.
    const text = fs.readFileSync(p.grantFile, 'utf-8');
    const root = read(p.grantFile);
    expect(root.providers[ID]).toStrictEqual({
      mode: 'exchange',
      tokenEndpoint: 'https://idp.example/oauth/token',
      clientId: 'broker-client',
    });
    expect(root.bindings).toHaveLength(rootBefore.bindings.length + 1);
    expect(root.bindings[root.bindings.length - 1]).toStrictEqual({
      grant: GRANT,
      match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
      resolve: {
        mode: 'exchange',
        providerId: ID,
        scope: 'orders.read',
        audience: 'https://orders-api.example',
        ttlSeconds: 300,
      },
    });

    // Every other member is as it was, in the order it was in.
    const rest = read(p.grantFile);
    delete rest.providers[ID];
    rest.bindings.pop();
    expect(rest).toStrictEqual(rootBefore);
    expect(Object.keys(root)).toEqual(Object.keys(rootBefore));
    expect(Object.keys(root.providers)).toEqual([FIRST, ID]);

    // Written whole: two spaces and a final newline.
    expect(text).toBe(`${JSON.stringify(root, null, 2)}\n`);

    // One file was replaced and none was added: no key, no public key, no file left over.
    const after = stateOf(p);
    expect(after.names).toEqual(before.names);
    expect(after.mode).toBe(FILE_MODE);

    // The ok: line names the id, the grant and the file; then the start, and the next command.
    expect(ran.out[0]).toMatch(/^ {2}ok: /);
    expect(ran.out[0]).toContain(ID);
    expect(ran.out[0]).toContain(GRANT);
    expect(ran.out[0]).toContain(p.grantFile);
    expect(ran.out.filter((l) => l.includes('ok:'))).toHaveLength(1);
    const told = ran.out.join('\n');
    expect(told).toMatch(/reads the grant file once, at start/);
    expect(told).toContain(`broker check ${ID}`);
  });

  it('a result the loader refuses leaves the old file byte for byte', async () => {
    // Made at run time: a URL with a user name and a password reads as a credential.
    const user = `u${crypto.randomBytes(4).toString('hex')}`;
    const pass = crypto.randomBytes(9).toString('hex');
    const cases: Array<{ name: string; options: ConnectOptions; says: RegExp }> = [
      {
        name: 'plain http to a host that is not loopback',
        options: flags({ tokenEndpoint: 'http://idp.example/oauth/token' }),
        says: /tokenEndpoint must be an https URL/,
      },
      {
        name: 'a user name and password in the token endpoint',
        options: flags({ tokenEndpoint: `https://${user}:${pass}@idp.example/oauth/token` }),
        says: /must not carry a user name or password/,
      },
      { name: 'a TTL of 0', options: flags({ ttl: '0' }), says: /ttlSeconds/ },
      { name: 'a grant that is already bound', options: flags({ grant: FIRST_GRANT }), says: /duplicate binding/ },
    ];

    for (const c of cases) {
      const p = plant();
      const before = stateOf(p);

      const ran = await connect(p.grantFile, ID, c.options);

      expect(ran.code, c.name).toBe(1);
      expect(ran.out, c.name).toEqual([]);
      expectUntouched(p, before);
      const said = ran.err.join('\n');
      expect(said, c.name).toMatch(c.says);
      // The loader's text names the grant file, and no line names the file that was tried.
      expect(said, c.name).toContain(`Failed to load grants from ${p.grantFile}: `);
      for (const name of namedFilesOf(p, said)) expect(before.names, c.name).toContain(name);
      expect(said, c.name).toMatch(/was not changed/);
      expect(said.includes(pass), c.name).toBe(false);
    }
  });

  it('an id that is already there, a file that does not exist, a file with a repeated member and a file whose key is missing are refused', async () => {
    // An id that is already there: the entry is never overwritten.
    const taken = plant();
    const takenBefore = stateOf(taken);
    const again = await connect(taken.grantFile, FIRST, flags());
    expect(again.code).toBe(1);
    expect(again.err.join('\n')).toContain(`already has a provider "${FIRST}"`);
    expect(again.err.join('\n')).toContain(taken.grantFile);
    expectUntouched(taken, takenBefore);

    // No file: connect creates none.
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'broker-connect-none-'));
    dirs.push(empty);
    const missing = path.join(empty, 'grants.json');
    const none = await connect(missing, ID, flags());
    expect(none.code).toBe(EXIT_USAGE);
    expect(none.err.join('\n')).toContain(`Grant file ${missing} does not exist.`);
    expect(fs.readdirSync(empty)).toEqual([]);

    // A repeated member: refused by the loader as it stands, before anything is added.
    const repeated = plant({
      text: (root) => JSON.stringify(root, null, 2).replace('"version": 1,', '"version": 1,\n  "version": 1,'),
    });
    const repeatedBefore = stateOf(repeated);
    const twice = await connect(repeated.grantFile, ID, flags());
    expect(twice.code).toBe(1);
    expect(twice.err.join('\n')).toContain('duplicate member "version"');
    expect(twice.err.join('\n')).toContain(repeated.grantFile);
    expectUntouched(repeated, repeatedBefore);

    // No key: the loads are read-only, so none is created.
    const keyless = plant({ writeKey: false });
    const keylessBefore = stateOf(keyless);
    const noKey = await connect(keyless.grantFile, ID, flags());
    expect(noKey.code).toBe(1);
    expect(noKey.err.join('\n')).toContain('does not exist, and this command creates no file');
    expect(noKey.err.join('\n')).toContain('start the broker once');
    expectUntouched(keyless, keylessBefore);
    expect(fs.existsSync(keyless.keyFile)).toBe(false);

    for (const ran of [again, none, twice, noKey]) expect(ran.out).toEqual([]);
  });

  it('it makes no request, and a flag not given writes no member', async () => {
    // The audience listens and counts; the token endpoint is a closed port. Neither is called.
    let connections = 0;
    const api = http.createServer((_req, res) => res.end());
    api.on('connection', () => { connections++; });
    servers.push(api);
    await new Promise<void>((done) => api.listen(0, '127.0.0.1', () => done()));
    const audience = `http://127.0.0.1:${(api.address() as net.AddressInfo).port}`;
    const tokenEndpoint = `http://127.0.0.1:${await closedPort()}/token`;

    const p = plant();
    const ran = await connect(p.grantFile, ID, {
      tokenEndpoint, grant: GRANT, trustClass: 'orders:read', scope: 'orders.read', audience, ttl: '60',
    });

    expect(ran.err).toEqual([]);
    expect(ran.code).toBe(0);
    expect(connections).toBe(0);

    const root = read(p.grantFile);
    expect(root.providers[ID]).toStrictEqual({ mode: 'exchange', tokenEndpoint });
    expect(Object.keys(root.providers[ID])).not.toContain('clientId');
    const binding = root.bindings[root.bindings.length - 1];
    expect(binding.match).toStrictEqual({ trustClass: 'orders:read' });
    expect(Object.keys(binding.match)).not.toContain('minTrustLevel');
    expect(Object.keys(binding.match)).not.toContain('oasbLevel');
    expect(binding.resolve).toStrictEqual({
      mode: 'exchange', providerId: ID, scope: 'orders.read', audience, ttlSeconds: 60,
    });
  });

  it('a number that is not digits only is a usage error, and nothing is written', async () => {
    for (const bad of [{ ttl: 'abc' }, { ttl: '' }, { ttl: '-5' }, { ttl: '1.5' }, { ttl: '3e2' }, { minTrustLevel: 'three' }, { minTrustLevel: '+3' }]) {
      const p = plant();
      const before = stateOf(p);

      const ran = await connect(p.grantFile, ID, flags(bad));

      expect(ran.code, JSON.stringify(bad)).toBe(EXIT_USAGE);
      expect(ran.out).toEqual([]);
      expect(ran.err).toHaveLength(1);
      expect(ran.err[0]).toContain('ttl' in bad ? '--ttl' : '--min-trust-level');
      expect(ran.err[0]).toContain(CONNECT_USAGE);
      expectUntouched(p, before);
    }
  });

  it('an id that every object answers to is written as a member like any other', async () => {
    const p = plant();

    const ran = await connect(p.grantFile, '__proto__', flags());

    expect(ran.err).toEqual([]);
    expect(ran.code).toBe(0);
    const root = read(p.grantFile);
    expect(Object.keys(root.providers)).toEqual([FIRST, '__proto__']);
    const loaded = await loadGrantConfig(p.grantFile, { readOnly: true });
    expect(loaded.tokenEndpoints.get('__proto__')).toBe('https://idp.example/oauth/token');

    // And once there, it is there: a second run refuses it.
    const before = stateOf(p);
    const again = await connect(p.grantFile, '__proto__', flags({ grant: 'grant://other-db' }));
    expect(again.code).toBe(1);
    expectUntouched(p, before);
  });
});
