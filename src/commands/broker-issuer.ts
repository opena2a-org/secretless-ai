import * as path from 'path';
import { runIssuerExport } from '../broker/issuer';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE } from '../argv';

/** The one form `broker issuer` takes, as its usage errors print it. */
export const ISSUER_EXPORT_USAGE =
  'secretless-ai broker issuer export --out <dir> [--grant-file <path>] [--no-previous]';

/**
 * `broker issuer export --out <dir> [--grant-file <path>] [--no-previous]`.
 *
 * `args` starts after `issuer`. A token the command does not take is refused before anything
 * is read or written, so EXIT_USAGE; exit 1 is left to an export that was refused
 * (src/broker/issuer.ts).
 */
export async function runBrokerIssuer(args: string[]): Promise<number> {
  const usageError = (message: string): number => {
    console.error(`\n  ${message}\n\n  Usage: ${ISSUER_EXPORT_USAGE}\n`);
    return EXIT_USAGE;
  };

  if (args[0] !== 'export') {
    return usageError(
      args[0] === undefined
        ? 'broker issuer needs a command. Its one command is export.'
        : `Unknown broker issuer command: ${escapeForDisplay(args[0])}. Its one command is export.`,
    );
  }

  let outDir: string | undefined;
  let grantFile: string | undefined;
  let includePrevious = true;
  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--no-previous') {
      includePrevious = false;
    } else if (arg === '--out' || arg === '--grant-file') {
      const value = args[++i];
      if (value === undefined || value === '') return usageError(`${arg} needs a path.`);
      if (arg === '--out') outDir = path.resolve(value);
      else grantFile = path.resolve(value);
    } else {
      return usageError(`broker issuer export does not take ${escapeForDisplay(arg)}.`);
    }
  }
  if (outDir === undefined) {
    return usageError('broker issuer export needs --out <dir>, the folder the two files are written under.');
  }

  return runIssuerExport({ outDir, grantFile, includePrevious });
}
