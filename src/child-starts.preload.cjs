'use strict';
/**
 * Loaded into the CLI by src/docs-env-unlisted-values.test.ts, with
 * `--require` in NODE_OPTIONS, before the CLI's first line runs.
 *
 * It writes one JSON line to the file named by CHILD_STARTS_LOG for every
 * program the CLI asks to start: the program and its arguments. The program
 * itself is never started. In its place the call starts node with a script
 * that prints nothing and exits 1, so the CLI gets a child that failed, as it
 * would from a program that refused it.
 *
 * This is how a test learns that the CLI reached for `/usr/bin/security` or
 * `secret-tool` without the keychain of this machine being asked anything.
 */
const fs = require('fs');
const childProcess = require('child_process');

const LOG = process.env.CHILD_STARTS_LOG;
const STAND_IN = ['-e', 'process.exit(1)'];

function record(program, args) {
  fs.appendFileSync(LOG, JSON.stringify({ program: String(program), args: args.map(String) }) + '\n');
}

if (LOG) {
  // `spawn`, `spawnSync`, `execFile`, `execFileSync`: (file, [args], ...rest).
  for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
    const original = childProcess[name];
    childProcess[name] = function (file, ...rest) {
      const hasArgs = Array.isArray(rest[0]);
      record(file, hasArgs ? rest[0] : []);
      return original.call(this, process.execPath, STAND_IN, ...(hasArgs ? rest.slice(1) : rest));
    };
  }
  // `exec`, `execSync`: (command, ...rest). The command line is recorded whole.
  for (const name of ['exec', 'execSync']) {
    const original = childProcess[name];
    childProcess[name] = function (command, ...rest) {
      record(command, []);
      return original.call(this, `"${process.execPath}" -e "process.exit(1)"`, ...rest);
    };
  }
}
