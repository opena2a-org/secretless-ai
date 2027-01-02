/**
 * The proxy route: `/g/<grant>/<path>` on the broker.
 *
 * An agent that reads its API base URL from the environment is pointed at
 * `http://127.0.0.1:<port>/g/<grant>` and keeps calling its API the way it always has. The
 * broker turns each call into the input `POST /grant` takes and hands it to the grant resolver,
 * so a proxied call is verified, decided, audited and run in the worker exactly as a grant is.
 * That includes the binding's field list: when the grant names the fields an agent may read, the
 * resolver replaces every other value of the answer before this route sees it (./answer-fields),
 * so the route has no unfiltered answer to send. A binding that names labels is read the same
 * way, by the label its map gives each field (./answer-labels), and the resolver writes the
 * record of that read.
 * A binding that names a guard has the resolver hand the request to it before anything is sent
 * and the answer to it after those rules (./proxy-guard); a refusal by the guard is answered
 * as every denial is, and its record holds the direction and the fault.
 *
 * This file holds the two parts of that translation that are not HTTP handling: reading the
 * grant and the operation out of the request URL, and reading the agent's credential from the
 * file named at start. The route itself is `BrokerServer.handleProxy`.
 */

import * as fs from 'fs';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { GRANT_SCHEME } from '../grant';
import { parseJsonRefusingDuplicates } from './strict-json';

/** The path prefix of the proxy route. The grant name is the segment after it. */
export const PROXY_PREFIX = '/g/';

/** The methods the proxy route forwards. Any other answers 405. */
export const PROXY_METHODS: readonly string[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

/**
 * The largest agent credential file read, in bytes. A signed credential is a few kilobytes; a
 * file past this is not one, and is not read into memory on every call.
 */
const MAX_CREDENTIAL_BYTES = 256 * 1024;

/** What a proxied request names: the grant, and the path and query of the operation. */
export interface ProxyTarget {
  /** `grant://<name>`, with the name exactly as the URL carries it. */
  grant: string;
  /** The operation path, relative to the binding's audience. Always starts with `/`. */
  path: string;
  /** The query parameters, decoded. Absent when the URL carries none. */
  query?: Record<string, string>;
}

/**
 * Read `/g/<name>/<rest>?<query>` into the grant and the operation's path and query.
 *
 * The name is taken as written, with no decoding, and is not judged here: the grant resolver
 * parses the reference, so a name outside the grant grammar is denied and recorded there like
 * any other grant request that names one. The path is `/<rest>` as written, so a rest that
 * begins with a slash yields a protocol-relative path, which the resolver and the worker refuse
 * before anything is forwarded.
 *
 * A query key that appears twice is refused: an operation carries one value per key, and
 * keeping the first or the last would forward a request the agent's client did not build.
 */
/**
 * The grant reference a proxied call's URL names: its first path segment after the prefix, as
 * `grant://<name>`. Read from the path alone, so a URL whose query is refused still names it.
 */
export function proxyGrantRef(url: string): string {
  const mark = url.indexOf('?');
  const afterPrefix = (mark === -1 ? url : url.slice(0, mark)).slice(PROXY_PREFIX.length);
  const slash = afterPrefix.indexOf('/');
  return `${GRANT_SCHEME}${slash === -1 ? afterPrefix : afterPrefix.slice(0, slash)}`;
}

export function parseProxyTarget(url: string): ProxyTarget | { error: string } {
  const mark = url.indexOf('?');
  const rawPath = mark === -1 ? url : url.slice(0, mark);
  const rawQuery = mark === -1 ? '' : url.slice(mark + 1);

  const afterPrefix = rawPath.slice(PROXY_PREFIX.length);
  const slash = afterPrefix.indexOf('/');
  const rest = slash === -1 ? '' : afterPrefix.slice(slash + 1);

  const target: ProxyTarget = { grant: proxyGrantRef(url), path: `/${rest}` };

  const pairs: Array<[string, string]> = [];
  const seen = new Set<string>();
  for (const [key, value] of new URLSearchParams(rawQuery)) {
    if (seen.has(key)) {
      return {
        error: `Repeated query parameter ${JSON.stringify(key)} (an operation carries one value per parameter)`,
      };
    }
    seen.add(key);
    pairs.push([key, value]);
  }
  // Object.fromEntries defines each key as an own property, `__proto__` included.
  if (pairs.length > 0) target.query = Object.fromEntries(pairs);

  return target;
}

/** True when the request's Content-Type is `application/json`, with or without parameters. */
export function isJsonContentType(header: string | undefined): boolean {
  if (header === undefined) return false;
  return header.split(';')[0].trim().toLowerCase() === 'application/json';
}

/**
 * True when `mode` lets a user other than the owner read or write the file. Permission bits
 * mean something else on Windows, where a file inherits its directory's access list, so
 * nothing is judged there.
 */
function openToOthers(mode: number): boolean {
  return process.platform !== 'win32' && (mode & 0o077) !== 0;
}

/**
 * Refuse, at start, an agent credential file the proxy route could not use: one that does not
 * exist, or one other users can read or write.
 *
 * The file's content is not judged here. It is read on each proxied call, so a credential that
 * is renewed in place is used without a restart, and one that cannot be read then is answered
 * and recorded then.
 */
export function assertAgentCredentialFile(file: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(file);
  } catch {
    throw new Error(
      `Agent credential file ${file} does not exist. The broker was not started: the proxy ` +
      `route presents this credential on every call, and starting without it would leave the ` +
      `route off while the command line says it is on.`,
    );
  }
  if (!stat.isFile()) {
    throw new Error(`Agent credential ${file} is not a file. The broker was not started.`);
  }
  const mode = stat.mode & 0o777;
  if (openToOthers(mode)) {
    throw new Error(
      `agent credential ${file} can be read or written by other users (mode ` +
      `${mode.toString(8)}). Whoever reads it can present it as this agent, and whoever writes ` +
      `it chooses the agent the proxy route speaks for. The broker was not started.\n` +
      `  Verify: ls -l ${file}\n` +
      `  Fix:    chmod 600 ${file}`,
    );
  }
}

/** The agent's credential as the proxy route presents it to the grant resolver. */
export interface AgentCredential {
  /** The credential's own `agentId`. */
  agentId: string;
  /** The credential as read. Its signature is checked by the resolver, not here. */
  atx: Atx;
}

/** What reading the agent's credential for one proxied call came to. */
export type AgentCredentialRead =
  | { ok: true; credential: AgentCredential }
  | { ok: false; reason: 'unreadable' | 'scanner-unavailable' };

/**
 * Read the agent's credential for one proxied call. It is `unreadable` when the file is
 * missing, is not a regular file, is open to other users, is too large, is not one JSON object,
 * repeats a member, or carries no `agentId`. `scanner-unavailable` is the fault of this
 * installation and not of the file: the duplicate-member scanner did not load, and the file is
 * not parsed without it.
 *
 * A refusal says nothing more about why. The caller answers with fixed text and records one
 * code, so no path, no file content and no error text from here reaches an agent or the audit
 * log. The mode is read from the same open file the content is, so the file judged is the file
 * read.
 */
export async function readAgentCredential(file: string): Promise<AgentCredentialRead> {
  const unreadable: AgentCredentialRead = { ok: false, reason: 'unreadable' };
  let text: string;
  try {
    const handle = await fs.promises.open(file, 'r');
    try {
      const stat = await handle.stat();
      if (!stat.isFile() || openToOthers(stat.mode & 0o777) || stat.size > MAX_CREDENTIAL_BYTES) {
        return unreadable;
      }
      text = await handle.readFile('utf-8');
    } finally {
      await handle.close();
    }
  } catch {
    return unreadable;
  }

  const parsed = await parseJsonRefusingDuplicates(text);
  if (!parsed.ok) {
    return parsed.reason === 'scanner-unavailable' ? { ok: false, reason: 'scanner-unavailable' } : unreadable;
  }
  const value = parsed.value;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return unreadable;
  const agentId = (value as { agentId?: unknown }).agentId;
  if (typeof agentId !== 'string' || agentId === '') return unreadable;
  return { ok: true, credential: { agentId, atx: value as Atx } };
}
