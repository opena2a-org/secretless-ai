/**
 * Named profiles, part 3 (#181): where a name is stored, across profiles.
 *
 * `secret list --all-profiles` lists the names each profile's store holds.
 * When `secret get NAME` or `run --only NAME` finds nothing in the store it
 * uses, the stores of the other profiles are asked for their NAMES, and a
 * profile that holds the name is named, with the command that reads it from
 * there. A value is never read for this, never compared and never printed.
 *
 * A store that cannot be opened or listed adds no hint: the miss is the
 * answer, and a hint is a bonus on top of it.
 */

import { SecretStore } from './secret-store';
import { readProfiles } from './backends/profiles';
import { escapeForDisplay } from './display-safe';

/** Opens the store of a profile by name; throws when it cannot. For tests. */
export type OpenProfileStore = (profile: string) => SecretStore;

export const openProfileStore: OpenProfileStore = (profile) => new SecretStore({ profile });

export interface ProfilesHoldingOptions {
  /** The profile whose store was asked first; it is not asked again. */
  current: string | undefined;
  /** Compare names ignoring case, as `run --only` does. */
  ignoreCase?: boolean;
  open?: OpenProfileStore;
}

/**
 * For each name, the other profiles whose store holds it, in profile order.
 * A name no other profile holds is left out. Names only; never throws.
 */
export async function profilesHolding(names: string[], options: ProfilesHoldingOptions): Promise<Map<string, string[]>> {
  const found = new Map<string, string[]>();
  if (names.length === 0) return found;
  const profiles = Object.keys(readProfiles().profiles).sort().filter((p) => p !== options.current);
  const open = options.open ?? openProfileStore;
  const key = (n: string) => (options.ignoreCase ? n.toUpperCase() : n);
  for (const profile of profiles) {
    let held: Set<string>;
    try {
      held = new Set((await open(profile).listSecrets()).map(key));
    } catch {
      continue;
    }
    for (const name of names) {
      if (!held.has(key(name))) continue;
      found.set(name, [...(found.get(name) ?? []), profile]);
    }
  }
  return found;
}

/** How a miss names the store that was asked. */
function askedStore(current: string | undefined): string {
  return current === undefined ? 'the store the config names' : `profile ${current}`;
}

/**
 * One line for each missed name another profile holds, naming those profiles
 * and the command that reads it from the first: `fix(name, profile)`.
 */
export function profileHintLines(
  found: Map<string, string[]>,
  current: string | undefined,
  fix: (name: string, profile: string) => string,
): string[] {
  const lines: string[] = [];
  for (const [name, profiles] of found) {
    const shown = escapeForDisplay(name);
    const where = profiles.length === 1 ? `profile ${profiles[0]}` : `profiles ${profiles.join(', ')}`;
    lines.push(`  ${shown} is stored in ${where}, not in ${askedStore(current)}.`);
    lines.push(`  To use it:  ${fix(name, profiles[0])}`);
  }
  return lines;
}
