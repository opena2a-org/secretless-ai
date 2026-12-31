/**
 * Whether the secretless-mcp wrapper starts a server: the whole decision it
 * makes before it spawns one, in its order.
 *
 * `mcp-wrapper.ts` imports this module, so it imports only what the wrapper
 * already runs: the binding checks of the vault, the place checks of
 * discovery and the pin check.
 */

import * as os from 'os';
import * as path from 'path';

import { checkLaunch } from './vault';
import type { McpBinding, McpLaunch, McpLaunchVerdict, McpVault } from './vault';
import { checkLaunchPlace } from './discover';
import type { McpPlaceVerdict } from './discover';
import { checkPin, secretlessHome } from './pins';
import type { PinCheck } from './pins';

/**
 * What checkStart decided: the server starts with the pair's secrets, or the
 * check that refused it. `binding` is the pair's binding, for every check
 * after checkLaunch passed it. Names, paths and codes only: a line that reads
 * it never prints a value, an id or a digest.
 */
export type McpStartVerdict =
  /** It starts, and the wrapper gives it these secrets. `pin` says how its program compared. */
  | { starts: true; binding: McpBinding; secrets: Record<string, string>; pin: Exclude<PinCheck, { pin: 'changed' }> }
  /** checkLaunch refused it: the entry carries no binding, or not the pair's, or another command. */
  | { starts: false; launch: Exclude<McpLaunchVerdict, { refused: false }> }
  /** checkLaunchPlace refused it, from the start directory. */
  | { starts: false; binding: McpBinding; place: Exclude<McpPlaceVerdict, { refused: false }> }
  /** Its program is not the one it is pinned to (see pins.ts). */
  | { starts: false; binding: McpBinding; changed: Extract<PinCheck, { pin: 'changed' }> }
  /** No secret is stored under the pair, so nothing would be given to it. */
  | { starts: false; binding: McpBinding; empty: true };

/**
 * The checks the wrapper runs before it starts a server, in this order:
 * checkLaunch (the entry carries the pair's binding and its bound command),
 * then checkLaunchPlace (where it is started), then checkPin (the program the
 * command names is the pinned one, where there is a pin), then that a secret
 * is stored under the pair. The wrapper's main() calls it, and so does mcp-status for
 * each entry it reports, with its own directory as `startDir`, so the line
 * and the launch agree by construction. The secrets are read only after every
 * other check passed; mcp-status counts their names and drops them. A pins file
 * that cannot be read throws, as a store that cannot be read does: whether the
 * program changed is then not known. `env` is the environment the server gets,
 * the process's own by default.
 *
 * `programDir` is the directory a relative path of the command is read from,
 * where that is not `startDir`. The wrapper gives none: the file its own
 * directory reaches is the one that would run. mcp-status gives the project
 * of an entry a home config keeps for one project (a projectKey): a client
 * starts that entry in that project wherever mcp-status runs, and protect-mcp
 * pinned it from there.
 */
export async function checkStart(
  vault: McpVault,
  launch: McpLaunch,
  options: { startDir?: string; home?: string; env?: NodeJS.ProcessEnv; programDir?: string } = {},
): Promise<McpStartVerdict> {
  const verdict = await checkLaunch(vault, launch);
  if (verdict.refused !== false) return { starts: false, launch: verdict };
  const place = checkLaunchPlace(verdict.binding, options);
  if (place.refused !== false) return { starts: false, binding: verdict.binding, place };
  const pin = checkPin(secretlessHome(options.home ?? os.homedir()), verdict.binding, {
    command: launch.command,
    args: launch.args,
    env: options.env ?? process.env,
    ...(startsInProject(verdict.binding) ? { baseDir: path.resolve(options.programDir ?? options.startDir ?? process.cwd()) } : {}),
  });
  if (pin.pin === 'changed') return { starts: false, binding: verdict.binding, changed: pin };
  const secrets = await vault.getServerSecrets(launch.client, launch.server);
  if (Object.keys(secrets).length === 0) return { starts: false, binding: verdict.binding, empty: true };
  return { starts: true, binding: verdict.binding, secrets, pin };
}

/** Whether a config entry belongs to one project, whose directory the client starts it in. */
function startsInProject(binding: Pick<McpBinding, 'scope' | 'projectKey'>): boolean {
  return binding.scope === 'project' || binding.projectKey !== undefined;
}
