import * as path from 'path';
import { startDaemon, stopDaemon, getLiveDaemonStatus } from '../broker/daemon';
import { runTry } from '../broker/try';
import { runCheck } from '../broker/check';
import { CONNECT_USAGE, runConnect } from '../broker/connect';
import { runBrokerIssuer } from './broker-issuer';
import { TOKEN_FILE } from '../broker/server';
import type { BrokerRoutes } from '../broker/types';
import { formatUptime } from './utils';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE } from '../argv';

/** What `broker check` takes, said after each refusal of its arguments. */
const CHECK_USAGE =
  'Usage: secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]';

/** The rule the usage states under the start options, wrapped to the terminal when printed. */
const ROUTE_RULE =
  'POST /grant and POST /resolve are on only when their files load. With no path given, the ' +
  'broker loads ~/.secretless-ai/broker-grants.json and ~/.secretless-ai/broker-policies.json ' +
  'when they exist. A path named on the command line must exist.';

export async function runBroker(args: string[]): Promise<number> {
  const subcommand = args[0];

  switch (subcommand) {
    case 'start': {
      // Parse optional flags
      let aimUrl: string | undefined;
      let aimToken: string | undefined;
      let port: number | undefined;
      let policyFile: string | undefined;
      let grantFile: string | undefined;
      let agentAtxFile: string | undefined;
      let noResolve = false;

      for (let i = 1; i < args.length; i++) {
        if (args[i] === '--aim-url' && args[i + 1]) {
          aimUrl = args[++i];
        } else if (args[i] === '--aim-token' && args[i + 1]) {
          aimToken = args[++i];
        } else if (args[i] === '--port' && args[i + 1]) {
          const parsed = parseInt(args[++i], 10);
          if (!isNaN(parsed) && parsed > 0 && parsed <= 65535) {
            port = parsed;
          } else {
            // Refused before the broker starts, so EXIT_USAGE; exit 1 is
            // left to a broker that could not start (#471).
            console.error(`\n  Invalid port: ${escapeForDisplay(args[i])}. Must be 1-65535.\n`);
            return EXIT_USAGE;
          }
        } else if (args[i] === '--policy-file' && args[i + 1]) {
          policyFile = path.resolve(args[++i]);
        } else if (args[i] === '--grant-file' && args[i + 1]) {
          grantFile = path.resolve(args[++i]);
        } else if (args[i] === '--agent-atx' && args[i + 1]) {
          agentAtxFile = path.resolve(args[++i]);
        } else if (args[i] === '--no-resolve') {
          noResolve = true;
        }
      }

      // A named policy file turns /resolve on and --no-resolve keeps it off. Refused before
      // the broker starts, so EXIT_USAGE (#471).
      if (noResolve && policyFile !== undefined) {
        console.error(
          '\n  --no-resolve together with --policy-file is refused: --policy-file turns on ' +
          'POST /resolve, and --no-resolve keeps it off. Pass one of them.\n',
        );
        return EXIT_USAGE;
      }

      console.log('\n  Secretless Broker\n');
      console.log('  Starting credential broker daemon...');

      try {
        const server = await startDaemon({
          aimUrl, aimToken, httpPort: port, policyFile, grantFile, noResolve, agentAtxFile,
        });
        const info = server.getStatus();
        console.log('  Broker is running.\n');
        console.log(`  PID:          ${info.pid}`);
        console.log(`  HTTP port:    ${info.httpPort}`);
        console.log(`  Socket:       ${info.socketPath}`);
        // startDaemon is given no tokenFile, so the token is at the default path, which
        // `broker status` and `broker stop` read.
        console.log(`  Token file:   ${escapeForDisplay(TOKEN_FILE)}`);
        console.log(`  AIM:          ${formatAimStatus(info.aimConfigured, info.aimReachable)}${aimUrl ? ` — ${aimUrl}` : ''}`);
        if (info.aimConfigured && !info.aimReachable) console.log(AIM_UNREACHABLE_NOTE);
        for (const row of routeRows(info.routes, info.policyCount, { policyFileNamed: policyFile !== undefined })) {
          console.log(row);
        }
        if (agentAtxFile !== undefined) console.log(proxyRow(info.routes, info.httpPort));
        console.log('\n  Press Ctrl+C to stop.\n');
        // The broker runs in this process, in the foreground. Returning here
        // would hand an exit code to the dispatcher, whose process.exit() ends
        // the broker that was just reported running. The process ends in the
        // SIGTERM/SIGINT handler startDaemon installs, which closes the server
        // and removes the PID file first.
        return await new Promise<number>(() => {});
      } catch (err) {
        console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
        return 1;
      }
    }

    case 'stop': {
      const stopped = stopDaemon();
      if (stopped) {
        console.log('\n  Broker daemon stopped.\n');
      } else {
        console.log('\n  Broker daemon is not running.\n');
      }
      return 0;
    }

    case 'status': {
      const brokerStatus = await getLiveDaemonStatus();
      if (!brokerStatus) {
        console.log('\n  Broker daemon is not running.\n');
        return 0;
      }

      const uptime = formatUptime(brokerStatus.uptimeSeconds);

      console.log('\n  Secretless Broker Status\n');
      console.log(`  Status:       running`);
      console.log(`  PID:          ${brokerStatus.pid}`);
      console.log(`  Uptime:       ${uptime}`);
      console.log(`  Started at:   ${brokerStatus.startedAt}`);
      console.log(`  HTTP port:    ${brokerStatus.httpPort}`);
      console.log(`  Socket:       ${brokerStatus.socketPath}`);
      console.log(`  AIM:          ${formatAimStatus(brokerStatus.aimConfigured, brokerStatus.aimReachable)}`);
      // Only from a live reply that carried the routes: the PID file does not say which routes
      // the broker serves, and a row the broker did not report would be a claim.
      if ('routes' in brokerStatus) {
        for (const row of routeRows(brokerStatus.routes, brokerStatus.policyCount)) console.log(row);
      }
      console.log(`  Policies:     ${brokerStatus.policyCount}`);
      console.log(`  Requests:     ${brokerStatus.requestCount}`);
      console.log();
      return 0;
    }

    case 'issuer':
      // The discovery document and key set a verifier reads (src/broker/issuer.ts).
      return runBrokerIssuer(args.slice(1));

    case 'try': {
      // One grant end to end against local stand-ins (src/broker/try.ts). It takes one flag;
      // a start option here would read as a setting the run does not use.
      let replayRefusal = false;
      for (const arg of args.slice(1)) {
        if (arg === '--replay-refusal') {
          replayRefusal = true;
        } else {
          console.error(
            `\n  broker try does not take ${escapeForDisplay(arg)}. Its one option is ` +
            '--replay-refusal, which replays the stand-in\'s refusal.\n',
          );
          return EXIT_USAGE;
        }
      }
      return runTry({ replayRefusal });
    }

    case 'check': {
      // Test one provider of the grant file against the real token endpoint and API
      // (src/broker/check.ts). A bad argument is refused here, before any request.
      const valueFlags = new Map<string, string | undefined>([
        ['--grant', undefined], ['--path', undefined], ['--grant-file', undefined],
      ]);
      let providerId: string | undefined;
      for (let i = 1; i < args.length; i++) {
        const arg = args[i];
        if (valueFlags.has(arg)) {
          const value = args[i + 1];
          if (value === undefined) {
            console.error(`\n  ${arg} needs a value. ${CHECK_USAGE}\n`);
            return EXIT_USAGE;
          }
          valueFlags.set(arg, value);
          i++;
        } else if (arg.startsWith('-')) {
          console.error(
            `\n  broker check does not take ${escapeForDisplay(arg)}. ${CHECK_USAGE}\n`,
          );
          return EXIT_USAGE;
        } else if (providerId === undefined) {
          providerId = arg;
        } else {
          console.error(
            `\n  broker check takes one provider id, and ${escapeForDisplay(arg)} is a second. ` +
            `${CHECK_USAGE}\n`,
          );
          return EXIT_USAGE;
        }
      }
      if (providerId === undefined) {
        console.error(`\n  broker check needs the id of a provider in the grant file. ${CHECK_USAGE}\n`);
        return EXIT_USAGE;
      }
      const grantFile = valueFlags.get('--grant-file');
      return runCheck(providerId, {
        grant: valueFlags.get('--grant'),
        path: valueFlags.get('--path'),
        grantFile: grantFile === undefined ? undefined : path.resolve(grantFile),
      });
    }

    case 'connect': {
      // Add one exchange provider and one binding to the grant file (src/broker/connect.ts).
      // A bad argument is refused here, before the grant file is read.
      const required = ['--token-endpoint', '--grant', '--trust-class', '--scope', '--audience', '--ttl'];
      const valueFlags = new Map<string, string | undefined>([
        ...required, '--client-id', '--min-trust-level', '--oasb-level', '--grant-file',
      ].map((flag) => [flag, undefined]));
      let providerId: string | undefined;
      for (let i = 1; i < args.length; i++) {
        const arg = args[i];
        if (valueFlags.has(arg)) {
          const value = args[i + 1];
          if (value === undefined) {
            console.error(`\n  ${arg} needs a value. ${CONNECT_USAGE}\n`);
            return EXIT_USAGE;
          }
          valueFlags.set(arg, value);
          i++;
        } else if (arg.startsWith('-')) {
          console.error(
            `\n  broker connect does not take ${escapeForDisplay(arg)}. ${CONNECT_USAGE}\n`,
          );
          return EXIT_USAGE;
        } else if (providerId === undefined) {
          providerId = arg;
        } else {
          console.error(
            `\n  broker connect takes one provider id, and ${escapeForDisplay(arg)} is a second. ` +
            `${CONNECT_USAGE}\n`,
          );
          return EXIT_USAGE;
        }
      }
      if (providerId === undefined) {
        console.error(`\n  broker connect needs an id for the new provider. ${CONNECT_USAGE}\n`);
        return EXIT_USAGE;
      }
      const given = (flag: string): string => valueFlags.get(flag) as string;
      const missing = required.filter((flag) => valueFlags.get(flag) === undefined);
      if (missing.length > 0) {
        console.error(`\n  broker connect needs ${missing.join(', ')}. ${CONNECT_USAGE}\n`);
        return EXIT_USAGE;
      }
      const grantFile = valueFlags.get('--grant-file');
      return runConnect(providerId, {
        tokenEndpoint: given('--token-endpoint'),
        clientId: valueFlags.get('--client-id'),
        grant: given('--grant'),
        trustClass: given('--trust-class'),
        minTrustLevel: valueFlags.get('--min-trust-level'),
        oasbLevel: valueFlags.get('--oasb-level'),
        scope: given('--scope'),
        audience: given('--audience'),
        ttl: given('--ttl'),
        grantFile: grantFile === undefined ? undefined : path.resolve(grantFile),
      });
    }

    case '--help':
    case '-h':
    default: {
      const isUnknown = subcommand && subcommand !== '--help' && subcommand !== '-h';
      if (isUnknown) {
        console.error(`\n  Unknown broker command: ${escapeForDisplay(subcommand)}`);
      }
      console.log('\n  Usage: secretless-ai broker <start|stop|status|issuer|try|check|connect>\n');
      console.log('  Commands:');
      console.log('    start    Start the credential broker daemon (foreground)');
      console.log('    stop     Stop the running broker daemon');
      console.log('    status   Show broker daemon status');
      console.log('    issuer   Write the files a verifier reads the broker\'s keys from (issuer export --out <dir>)');
      console.log('    try      Run one grant end to end on this machine, against local stand-ins');
      console.log('    check    Test one provider against its real token endpoint and API');
      console.log('             (check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>])');
      console.log('    connect  Add one exchange provider and one binding to the grant file');
      console.log('             (connect <id> --token-endpoint <url> [--client-id <id>]');
      console.log('             --grant <grant://name> --trust-class <class> [--min-trust-level <n>]');
      console.log('             [--oasb-level <floor>] --scope <scope> --audience <url>');
      console.log('             --ttl <seconds> [--grant-file <path>])\n');
      console.log('  Start options:');
      console.log('    --aim-url <url>        AIM server URL for identity verification');
      console.log('    --aim-token <token>    Bearer token for AIM auth; prefer env SECRETLESS_AIM_TOKEN:');
      console.log('                           a flag value shows in ps and shell history');
      console.log('    --port <port>          HTTP port (default: 19421)');
      console.log('    --grant-file <path>    Grant file path (turns on POST /grant)');
      console.log('    --agent-atx <path>     Agent credential file (turns on /g/<grant>/)');
      console.log('    --policy-file <path>   Policy file path (turns on POST /resolve)');
      console.log('    --no-resolve           Keep POST /resolve off (default policy file not read)\n');
      console.log(`${wrapWords(ROUTE_RULE, '  ', 80).join('\n')}\n`);
      console.log('  Serve grants only:');
      console.log('    secretless-ai broker start --grant-file <path> --no-resolve\n');
      console.log('  Serve one agent\'s API calls under its grants. The agent sets its API base URL');
      console.log('  to http://127.0.0.1:<port>/g/<grant> and sends the broker token as its bearer:');
      console.log('    secretless-ai broker start --grant-file <path> --agent-atx <path>\n');
      console.log('  Watch a grant work, then watch one refused (no broker files are read or written):');
      console.log('    secretless-ai broker try');
      console.log('    secretless-ai broker try --replay-refusal\n');
      console.log('  Add a provider and a binding to the grant file, then test them. The file is');
      console.log('  replaced only by one that loads, and no request is made:');
      console.log('    secretless-ai broker connect orders-idp --token-endpoint https://idp.example.com/token \\');
      console.log('      --grant grant://orders-db --trust-class orders:read --scope orders.read \\');
      console.log('      --audience https://api.example.com --ttl 300');
      console.log('    secretless-ai broker check orders-idp\n');
      // Asked for, the usage is the answer. With no subcommand nothing ran,
      // so that exits EXIT_USAGE as an unknown one does (#127).
      return subcommand === '--help' || subcommand === '-h' ? 0 : EXIT_USAGE;
    }
  }
}

/** Printed under the AIM: row of the start screen when a configured AIM did not answer at start. */
export const AIM_UNREACHABLE_NOTE = '                Grants are denied until AIM answers.';

export function formatAimStatus(configured: boolean, reachable: boolean): string {
  if (!configured) return 'not configured';
  if (reachable) return 'configured (reachable)';
  return 'configured (unreachable)';
}

/**
 * The `Grants:` and `Resolve:` rows for a broker's routes. `broker start` and `broker status`
 * both print them from here, so the same state reads byte for byte alike on both screens.
 *
 * A row names no file and no count the routes did not carry: the routes `broker status` prints
 * come from the running daemon's reply, which another build may have written. A reason this
 * build does not know prints `off` alone, never the reply's string.
 *
 * `start` adds the lines only the start screen carries: the `Public key:` row under a served
 * `Grants:`, with a note when this start created the key, and, when the default policy file
 * turned `/resolve` on beside served grants, a note that names `--no-resolve`. A policy file
 * named on the command line states its intent and gets no note.
 */
export function routeRows(
  routes: BrokerRoutes,
  policyCount: number,
  start?: { policyFileNamed: boolean },
): string[] {
  const rows: string[] = [];

  const grant = routes.grant;
  const source = grant.served && grant.source !== null && typeof grant.source === 'object' ? grant.source : null;
  let grants = 'off, no grant file';
  if (grant.served) {
    grants = 'on';
    if (typeof source?.file === 'string') {
      grants += `, grant file ${escapeForDisplay(source.file)}`;
      if (typeof source.bindingCount === 'number' && typeof source.providerCount === 'number') {
        grants += ` (${countOf(source.bindingCount, 'binding')}, ${countOf(source.providerCount, 'provider')})`;
      }
    }
  }
  rows.push(`  Grants:       ${grants}`);
  if (start && typeof source?.assertionPublicKeyFile === 'string') {
    rows.push(`  Public key:   ${escapeForDisplay(source.assertionPublicKeyFile)}`);
    if (source.assertionKeyCreated === true) {
      rows.push('                Register this new key with each provider in the grant file.');
    }
  }

  const resolve = routes.resolve;
  let resolveValue: string;
  if (resolve.served) {
    const rules = countOf(policyCount, 'rule');
    resolveValue = typeof resolve.policyFile === 'string'
      ? `on, policy file ${escapeForDisplay(resolve.policyFile)} (${rules})`
      : `on (${rules})`;
  } else if (resolve.reason === 'noPolicyFile') {
    resolveValue = 'off, no policy file';
  } else if (resolve.reason === 'disabled') {
    resolveValue = 'off, --no-resolve';
  } else {
    resolveValue = 'off';
  }
  rows.push(`  Resolve:      ${resolveValue}`);
  if (start && !start.policyFileNamed && grant.served && resolve.served) {
    rows.push('                Pass --no-resolve to serve grants only.');
  }

  return rows;
}

/**
 * The `Proxy:` row of the start screen, printed when `--agent-atx` was passed. The proxy route
 * is served only beside grants, so without them the row says why it is off. `/status` does not
 * report the route, so `broker status` prints no such row.
 */
export function proxyRow(routes: BrokerRoutes, httpPort: number): string {
  return routes.grant.served
    ? `  Proxy:        on, http://127.0.0.1:${httpPort}/g/<grant>/`
    : '  Proxy:        off, no grant file';
}

function countOf(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

/** `text` in lines of at most `width` columns, each led by `indent`, broken between words. */
function wrapWords(text: string, indent: string, width: number): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    if (line && indent.length + line.length + 1 + word.length > width) {
      lines.push(indent + line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) lines.push(indent + line);
  return lines;
}
