import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterAll } from 'vitest';

/** The built wrapper in this checkout's `dist/`. */
const BUILT_WRAPPER = path.resolve(__dirname, '..', '..', 'dist', 'mcp-wrapper.js');

/**
 * A path to give protect-mcp as `wrapperPath` in a test that also starts the
 * built wrapper or the built CLI: a link to the built wrapper in a folder of
 * the calling file's own, removed when the file ends.
 *
 * runsThroughSecretlessWrapper (src/mcp/discover.ts) takes a path as a wrapper
 * when it is the running build's own or when it ends /mcp-wrapper.js and holds
 * `secretless`. Run from source, the build's own is src/mcp-wrapper.js, so the
 * path of dist/mcp-wrapper.js is recognised only in a checkout whose folder has
 * the word in its name. The folder made here has it, so the source and the
 * build recognise the link alike, and its real file is the built wrapper.
 *
 * A test that starts nothing built gives `thisBuildWrapperPath()` instead.
 * src/checkout-name.test.ts fails a file that gives the path under dist/.
 */
export function linkedWrapper(): string {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-wrapper-'));
  afterAll(() => { fs.rmSync(folder, { recursive: true, force: true }); });
  const link = path.join(folder, 'mcp-wrapper.js');
  fs.symlinkSync(BUILT_WRAPPER, link);
  return link;
}
