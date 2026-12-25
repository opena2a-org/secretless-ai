/**
 * The stores a detection command compares text with (#181).
 *
 * The prompt check, `clean` and `watch` look for stored values in text. They
 * follow no selection: not `--profile`, not SECRETLESS_PROFILE, not a
 * `.secretless` line, not `defaultProfile`. They compare with the store the
 * config names without a profile, as before, and with the store of EVERY
 * profile the user defined. A store that cannot be read is named by the
 * caller, which fails closed.
 *
 * A user who defines no profile gets `undefined` here, and the command reads
 * the one store as it always has.
 */

import { SecretStore } from './secret-store';
import { definedProfileNames, readProfiles } from './backends/profiles';

export interface DetectionSource {
  /** `undefined` for the store the config names without a profile. */
  profile: string | undefined;
  /** How a report names the store: `the configured store` or `profile <name>`. */
  label: string;
  /** Opens the store; throws when it cannot. */
  open: () => SecretStore;
}

/** Opens a store for detection: `undefined` is the store the config names. For tests. */
export type OpenDetectionStore = (profile: string | undefined) => SecretStore;

const defaultOpen: OpenDetectionStore = (profile) => new SecretStore({ profile: profile ?? false });

/**
 * Every store detection reads, or `undefined` when the user defines no
 * profile. File reads only; no store is opened here.
 */
export function detectionSources(open: OpenDetectionStore = defaultOpen): DetectionSource[] | undefined {
  const names = definedProfileNames(readProfiles());
  if (names.length === 0) return undefined;
  return [
    { profile: undefined, label: 'the configured store', open: () => open(undefined) },
    ...names.map((name) => ({ profile: name, label: `profile ${name}`, open: () => open(name) })),
  ];
}

/** The first line of an error, for a one-line report. */
export function firstLine(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  return message.split('\n').find((l) => l.trim() !== '')?.trim() ?? 'unknown error';
}
