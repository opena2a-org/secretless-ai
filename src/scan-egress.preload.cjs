'use strict';
/**
 * Loaded into the CLI by src/scan-egress.test.ts, with `--require` in
 * NODE_OPTIONS, before the CLI's first line runs.
 *
 * It writes one JSON line to the file named by SCAN_EGRESS_LOG for every
 * connection a socket opens, every name lookup and every datagram sent: the
 * host, the port and whether it was refused. A host that is not this machine
 * (127.0.0.0/8, ::1 or `localhost`) is refused before anything is sent to it:
 * the socket is destroyed with an error, the lookup calls back with one, the
 * datagram send throws. A first line, `{"kind":"loaded"}`, shows the file was
 * loaded in a run that opened no connection at all.
 *
 * A child process the CLI starts with node inherits NODE_OPTIONS and is
 * recorded the same way. A child that is another program is not.
 */
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const dgram = require('dgram');
const { promisify } = require('util');

const LOG = process.env.SCAN_EGRESS_LOG;

function record(entry) {
  fs.appendFileSync(LOG, JSON.stringify({ ...entry, pid: process.pid }) + '\n');
}

const loopback = new net.BlockList();
loopback.addSubnet('127.0.0.0', 8, 'ipv4');
loopback.addAddress('::1', 'ipv6');

function isLoopback(host) {
  const name = String(host).replace(/^\[|\]$/g, '').toLowerCase();
  if (name === 'localhost') return true;
  try {
    if (net.isIPv4(name)) return loopback.check(name, 'ipv4');
    if (net.isIPv6(name)) return loopback.check(name, 'ipv6');
  } catch {
    // An address the list cannot read is not known to be this machine.
  }
  return false;
}

function refusal(what, code) {
  const error = new Error(`scan-egress preload: ${what} is not on this machine, and was refused`);
  error.code = code;
  return error;
}

/** `socket.connect(options)`, `(port, host)`, `(path)`, or net's own `([options, callback])`. */
function connectTarget(args) {
  let first = args[0];
  if (Array.isArray(first)) first = first[0];
  if (first !== null && typeof first === 'object') {
    if (first.path !== undefined) return { path: String(first.path) };
    return { host: first.host === undefined ? 'localhost' : String(first.host), port: Number(first.port) };
  }
  if (typeof first === 'string' && !/^\d+$/.test(first)) return { path: first };
  return { host: typeof args[1] === 'string' ? args[1] : 'localhost', port: Number(first) };
}

function install() {
  record({ kind: 'loaded' });

  // TCP and TLS: `net.connect`, `tls.connect`, http, https and fetch all open
  // their socket through this method.
  const connect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    const target = connectTarget(args);
    if (target.path !== undefined) {
      // A socket file or named pipe of this machine: recorded, not a host.
      record({ kind: 'pipe', path: target.path });
      return connect.apply(this, args);
    }
    const refused = !isLoopback(target.host);
    record({ kind: 'connect', host: target.host, port: target.port, refused });
    if (!refused) return connect.apply(this, args);
    const error = refusal(`${target.host}:${target.port}`, 'ECONNREFUSED');
    process.nextTick(() => this.destroy(error));
    return this;
  };

  // Name lookups: the system resolver (`lookup`) and the DNS queries.
  const guardLookup = (via, original, promised) => function (name, ...rest) {
    const refused = !isLoopback(name);
    record({ kind: 'lookup', via, host: String(name), refused });
    if (!refused) return original.call(this, name, ...rest);
    const error = refusal(String(name), 'ENOTFOUND');
    if (promised) return Promise.reject(error);
    const callback = rest[rest.length - 1];
    if (typeof callback === 'function') process.nextTick(callback, error);
    return {};
  };
  const LOOKUPS = [
    'lookup', 'lookupService', 'reverse', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa',
    'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv',
    'resolveTlsa', 'resolveTxt',
  ];
  const holders = [
    [dns, false],
    [dns.Resolver.prototype, false],
    [dns.promises, true],
    [dns.promises.Resolver.prototype, true],
  ];
  for (const [holder, promised] of holders) {
    for (const via of LOOKUPS) {
      const original = holder[via];
      if (typeof original !== 'function') continue;
      const guarded = guardLookup(via, original, promised);
      // `promisify(dns.lookup)` resolves `{ address, family }` through this property.
      const custom = original[promisify.custom];
      if (custom) guarded[promisify.custom] = guardLookup(via, custom, true);
      holder[via] = guarded;
    }
  }

  // UDP. `send(msg, [offset, length,] port, [address])`; a send on a connected
  // socket names no port, and its peer was checked by `connect`.
  for (const via of ['send', 'connect']) {
    const original = dgram.Socket.prototype[via];
    dgram.Socket.prototype[via] = function (...args) {
      const at = via === 'connect' ? 0 : typeof args[1] === 'number' && typeof args[2] === 'number' ? 3 : 1;
      const port = args[at];
      if (typeof port !== 'number') return original.apply(this, args);
      const host = typeof args[at + 1] === 'string' ? args[at + 1] : 'localhost';
      const refused = !isLoopback(host);
      record({ kind: 'datagram', via, host, port, refused });
      if (refused) throw refusal(`${host}:${port}`, 'ECONNREFUSED');
      return original.apply(this, args);
    };
  }
}

if (LOG) install();
