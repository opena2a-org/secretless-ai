'use strict';
/**
 * Loaded into the CLI child of src/scan-egress.test.ts with `--require`.
 *
 * Writes one JSON line to the file named by SCAN_EGRESS_LOG for every
 * connection, datagram and name lookup this Node process asks for, with its
 * host and port, and refuses each one whose host is not loopback before a
 * packet leaves. The first line says the preload was loaded, so a log with no
 * connection in it is told apart from a preload that never ran.
 *
 * It sees Node's own `net`, `tls`, `http`, `https`, `fetch`, `dgram` and `dns`.
 * A program that is not Node, started by the child, is not seen.
 */
const dgram = require('dgram');
const dns = require('dns');
const fs = require('fs');
const { syncBuiltinESMExports } = require('module');
const net = require('net');

const append = fs.appendFileSync;
const log = process.env.SCAN_EGRESS_LOG;
if (!log) throw new Error('SCAN_EGRESS_LOG names no file to write the connections to');

function write(entry) {
  append(log, `${JSON.stringify(entry)}\n`);
}

function isLoopback(host) {
  const bare = String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/^::ffff:/, '');
  return bare === 'localhost' || bare === '::1' || (net.isIPv4(bare) && bare.startsWith('127.'));
}

/** Writes the request down; an error to refuse it with when it is not loopback. */
function check(kind, host, port) {
  const loopback = isLoopback(host);
  write({ kind, host: String(host), port: port === undefined ? null : Number(port), loopback });
  if (loopback) return undefined;
  return Object.assign(new Error(`refused by the test: ${kind} to a host that is not loopback`), { code: 'EGRESS_REFUSED' });
}

// Every TCP and TLS connection of Node, `fetch` included, goes through here.
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  // `net.connect` hands over its arguments already gathered in one array.
  const [first, second] = Array.isArray(args[0]) ? args[0] : args;
  const options = first !== null && typeof first === 'object' ? first : undefined;
  const socketPath = options ? options.path : (typeof first === 'string' && !/^\d+$/.test(first) ? first : undefined);
  // A socket file is on this machine and has no host.
  if (socketPath) return connect.apply(this, args);
  const host = options ? options.host : (typeof second === 'string' ? second : undefined);
  const refusal = check('connect', host || 'localhost', options ? options.port : first);
  if (!refusal) return connect.apply(this, args);
  process.nextTick(() => this.destroy(refusal));
  return this;
};

for (const name of ['send', 'connect']) {
  const original = dgram.Socket.prototype[name];
  dgram.Socket.prototype[name] = function (...args) {
    // connect(port, [address]) and send(msg, [offset, length], port, [address]).
    const rest = name === 'send' ? args.slice(1) : args;
    const at = rest.findIndex((a) => typeof a === 'string' && !/^\d+$/.test(a));
    const numbers = rest.filter((a) => typeof a === 'number');
    const refusal = check('datagram', at === -1 ? 'localhost' : rest[at], numbers[numbers.length - 1]);
    if (refusal) throw refusal;
    return original.apply(this, args);
  };
}

const LOOKUPS = /^(lookup|lookupService|resolve\w*|reverse)$/;

function guardLookups(target, promised) {
  for (const name of Object.getOwnPropertyNames(target)) {
    if (!LOOKUPS.test(name) || typeof target[name] !== 'function') continue;
    const original = target[name];
    target[name] = function (...args) {
      const refusal = check('lookup', args[0] || 'localhost');
      if (!refusal) return original.apply(this, args);
      if (promised) return Promise.reject(refusal);
      process.nextTick(args[args.length - 1], refusal);
      return undefined;
    };
  }
}

guardLookups(dns, false);
guardLookups(dns.promises, true);
for (const [Resolver, promised] of [[dns.Resolver, false], [dns.promises.Resolver, true]]) {
  for (let p = Resolver.prototype; p && p !== Object.prototype; p = Object.getPrototypeOf(p)) guardLookups(p, promised);
}

// `import { lookup } from 'dns'` reads the wrapped functions too.
syncBuiltinESMExports();
write({ kind: 'loaded' });
