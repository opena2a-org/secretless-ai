import { compareVersions, isVersion } from './mcp/wrapper-version';

/**
 * Which builds the recorded walkthrough may show. A render needs Docker and
 * cannot be part of a release commit, so the recording may stay at the last
 * release while package.json moves to the next one, and no further back.
 */

/** The lowest and the highest version the recording may show. */
export interface RecordingRange {
  /** The highest version below `current` that CHANGELOG.md gives a date: the last release before it. */
  previous: string;
  /** The version in package.json. */
  current: string;
}

/** The versions the recording may show, from the version in package.json and the text of CHANGELOG.md. */
export function recordingRange(current: string, changelog: string): RecordingRange {
  if (!isVersion(current)) throw new Error(`package.json: "${current}" is not a version`);
  const released = [...changelog.matchAll(/^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}\r?$/gm)].map(m => m[1]);
  const below = released.filter(version => compareVersions(version, current)! < 0).sort((a, b) => compareVersions(a, b)!);
  if (below.length === 0) throw new Error(`CHANGELOG.md has no "## [X.Y.Z] - YYYY-MM-DD" heading for a version below ${current}`);
  return { previous: below[below.length - 1], current };
}

/** Whether `version` is in the range, both ends included; a text that is not a version is not. */
export function admitsVersion(range: RecordingRange, version: string): boolean {
  if (!isVersion(version)) return false;
  return compareVersions(range.previous, version)! <= 0 && compareVersions(version, range.current)! <= 0;
}

/**
 * Whether a sidecar names the last release without showing the published
 * package. A build of any other version in the range may be a pack of a commit.
 */
export function isUnpublishedPrevious(
  range: RecordingRange,
  sidecar: { version: string; prerelease: boolean; npmIntegrity?: string },
): boolean {
  if (compareVersions(sidecar.version, range.previous) !== 0) return false;
  return !sidecar.npmIntegrity || sidecar.prerelease !== false;
}
