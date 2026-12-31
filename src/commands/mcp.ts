import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  bindingState,
  pinnedCommand,
  pinnedEntry,
  planMcpBindings,
  protectMcp,
  repointsToThisBuild,
  sameFile,
  wrapperBuild,
  wrapperChecksBinding,
} from '../mcp/protect';
import type {
  BindingCopyFile,
  BoundMcpServer,
  McpBindingFix,
  McpBindingState,
  CopiedBindingMcpServer,
  PinnedMcpServer,
  ProtectResult,
  ReboundMcpServer,
  RefusedNameMcpServer,
  RepointedMcpServer,
  SharedNameMcpServer,
  StoreBackFailure,
  UnboundMcpServer,
  UnmovedMcpServer,
  WrapperBuild,
} from '../mcp/protect';
import { discoverMcpConfigsDetailed, mcpConfigLocations, rewrittenByProtectMcp, thisBuildWrapperPath } from '../mcp/discover';
import type { McpConfigFile, McpPlaceVerdict, McpServerEntry, UncheckedMcpServer, UnparsedMcpConfig } from '../mcp/discover';
import { envSecretKind, mcpEnvSecrets } from '../mcp/env-secrets';
import { restoreConfig } from '../mcp/rewrite';
import { BindingWriteRefusedError, McpVault, boundEntryName, isPerMachineStore, ownsBinding } from '../mcp/vault';
import { bindingHomeId, readBindingHomeId } from '../mcp/binding-home-id';
import type { BindingHomeIdError } from '../mcp/binding-home-id';
import type { McpBinding } from '../mcp/vault';
import { PinsFileError, checkPin, pinEntry, pinIsIn, programLines, removePins, secretlessHome } from '../mcp/pins';
import { HISTORY_FILE, readHistory } from '../mcp/history';
import { checkStart } from '../mcp/start-check';
import type { McpStartVerdict } from '../mcp/start-check';
import { isVersion, packageVersionAbove } from '../mcp/wrapper-version';
import { describeUnsupportedBackend, notReadLine, resolveBackendType, unsupportedBackend, UnsupportedBackendError, type UnsupportedBackend } from '../backends/config';
import { effectiveBackendName } from '../backends/factory';
import { KeychainNoAnswerError, UNATTENDED_FIRST_CALL_TIMEOUT_MS } from '../backends/bounded-child';
import type { KeychainFirstCall } from '../backends/bounded-child';
import type { SelectableBackendType } from '../backends/config';
import { listedName } from '../secret-value';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE, readWrapperArgv, wrapperFlag } from '../argv';
import type { WrapperArgv } from '../argv';
import { printedCommand } from '../printed-command';
import { VERSION, formatCommandError } from './utils';

function getWrapperPath(): string {
  return thisBuildWrapperPath();
}

/**
 * A config as output names it: a home config by its client and full path, a
 * project-level config by its client and its path from the project, and a
 * bare mcp.json, whose client is not established, by that path alone. The
 * server map of one project in ~/.claude.json also names that project, as
 * `claude-code (/home/you/.claude.json, project /home/you/app)`.
 */
function configLabel(config: { client: string; filePath: string; projectPath?: string; projectKey?: string }): string {
  const where = config.projectPath ?? config.filePath;
  if (config.projectKey !== undefined) return `${config.client} (${where}, project ${listedName(config.projectKey)})`;
  return config.client === 'unknown' ? where : `${config.client} (${where})`;
}

/**
 * The answer when no config was found: every path looked in, generated from
 * the discovery list (home paths with ~, project paths from the project
 * directory), then the verdict.
 */
function printNoConfigFound(): void {
  console.log('  Looked in:');
  for (const location of mcpConfigLocations()) {
    console.log(`    ${location.scope === 'home' ? path.join('~', location.relativePath) : location.relativePath}`);
  }
  console.log();
  console.log('  No MCP configurations found.\n');
}

/**
 * List each MCP config that exists but could not be read or parsed. A command
 * that passes over one names it: the servers in it, and any plaintext secrets
 * there, were not acted on, so leaving it out reads as clean or absent.
 */
function printUnparsedConfigs(unparsed: UnparsedMcpConfig[], marker: string): void {
  for (const config of unparsed) {
    console.log(`  ${configLabel(config)}`);
    console.log(`    ? ${marker}: ${config.reason}`);
    console.log();
  }
}

/** `command` as a line names it: for this build (see printed-command.ts). */
const cliCommand = (command: string): string => printedCommand(command, VERSION);

/** The count of configs printUnparsedConfigs listed, what was not done to them, and the command to run once they are fixed. */
function printUnparsedFix(count: number, consequence: string, command: string): void {
  console.log(`  ${count} config(s) could not be parsed, so ${consequence}.`);
  console.log(`  Fix the file(s) above, then run \`${cliCommand(command)}\` again.\n`);
}

/**
 * One line for each server entry with a part that could not be read. That part
 * was not checked for secrets, so the server is never listed as clean.
 */
function printUncheckedServers(servers: UncheckedMcpServer[]): void {
  for (const server of servers) {
    console.log(`    ? ${listedName(server.name)}: ${server.part} not checked: ${server.reason}`);
  }
}

/** The count of servers printUncheckedServers listed, the shape that can be read, and the command to run once they are fixed. */
function printUncheckedFix(count: number, command: string): void {
  console.log(`  ${count} server(s) have a part that could not be read, so it was not checked for secrets.`);
  console.log('  A server is a JSON object, and its env is a JSON object of string values.');
  console.log(`  Fix the entries above, then run \`${cliCommand(command)}\` again.\n`);
}

/** One line for each server, under the label of its config, in the order given. */
function printUnderConfigs<T extends { client: string; filePath: string; projectPath?: string; projectKey?: string }>(
  servers: T[],
  line: (server: T) => string,
): void {
  let label: string | undefined;
  for (const server of servers) {
    const next = configLabel(server);
    if (next !== label) {
      if (label !== undefined) console.log();
      console.log(`  ${next}`);
      label = next;
    }
    console.log(line(server));
  }
  console.log();
}

/**
 * Each server protect-mcp left because a protected server reads its secrets
 * by the same name, under its config and naming the config of that server,
 * or with its reason where it has one (a binding another secretless home
 * stored), then why and what to do.
 */
function printSharedNameServers(servers: SharedNameMcpServer[]): void {
  printUnderConfigs(servers, (server) => {
    if (server.reason !== undefined) return `    ? ${listedName(server.server)}: not protected: ${server.reason}`;
    if (server.boundTo !== undefined) {
      const pair = listedName(`${server.client}/${server.server}`);
      return `    ? ${listedName(server.server)}: not protected: the secrets stored under ${pair} are bound to ${boundEntryName(server.boundTo)}`;
    }
    const holder = configLabel({ client: server.client, ...server.protectedIn });
    return `    ? ${listedName(server.server)}: not protected: its name is taken by a protected server in ${holder}`;
  });
  console.log(`  ${servers.length} server(s) were not protected, so their secrets are still in plaintext.`);
  console.log('  Secrets are stored under the client and server name, and a protected server reads its secrets by that name.');
  console.log(`  Rename each server listed above, then run \`${cliCommand('protect-mcp')}\` again.\n`);
}

/**
 * Each server protect-mcp left because the store refuses its name, under its
 * config and with why, then what to do.
 */
function printRefusedNameServers(servers: RefusedNameMcpServer[]): void {
  printUnderConfigs(servers, (server) => `    ? ${listedName(server.server)}: not protected: ${server.reason}`);
  console.log(`  ${servers.length} server(s) were not protected, so their secrets are still in plaintext.`);
  console.log('  The store takes a server name that is not empty, holds only A-Z, a-z, 0-9, - and _, and does not begin with -.');
  console.log(`  Rename each server listed above, then run \`${cliCommand('protect-mcp')}\` again.\n`);
}

/**
 * Each server with secrets protect-mcp left in its env, wrapped or not, under
 * its config and with why, then what to do.
 */
function printUnmovedServers(servers: UnmovedMcpServer[]): void {
  printUnderConfigs(servers, (server) => `    ? ${listedName(server.server)}: secrets not moved: ${server.reason}`);
  console.log(`  ${servers.length} server(s) have secrets in plaintext in their env that were not encrypted.`);
  console.log(`  Move each value out of its file and rotate it, then run \`${cliCommand('mcp-status')}\` again.\n`);
}

/** `, project <key>` for an entry kept for one project in ~/.claude.json, otherwise nothing. */
function projectSuffix(entry: { projectKey?: string }): string {
  return entry.projectKey === undefined ? '' : `, project ${listedName(entry.projectKey)}`;
}

/**
 * The line for a .mcp.json entry bound again after its project directory
 * moved: the directory it was bound in. Such an entry's command and arguments
 * are the ones it was bound with; one whose command or arguments changed is
 * left, and listed with why among the entries not bound.
 */
const MOVED_LINE = (server: string, moved: { directory: string }): string =>
  `    + ${listedName(server)}: bound again; its project directory moved from ${listedName(moved.directory)}`;

/**
 * The line for a home entry at its binding's place that carried no id or
 * another one, given its binding's id, and the change when its command or
 * arguments changed since it was bound.
 */
const OUT_OF_DATE_LINE = (server: string, commandChanged: boolean): string =>
  `    ~ ${listedName(server)}: it did not carry the binding stored for it${commandChanged ? ', and its command or arguments changed since it was bound' : ''}; bound again`;

/**
 * The servers protect-mcp bound this run, under their configs: bound in
 * place, bound in place of a server no longer in its config, bound again
 * after their project directory moved, bound again after their command
 * changed, and given their binding's id again. Then the count.
 */
function printBoundServers(bound: BoundMcpServer[], rebound: ReboundMcpServer[]): void {
  const boundLine = (server: BoundMcpServer): string => {
    if (server.movedFrom !== undefined) return MOVED_LINE(server.server, server.movedFrom);
    return server.tookOver === undefined
      ? `    + ${listedName(server.server)}: bound`
      : `    + ${listedName(server.server)}: bound (took over the binding of server "${listedName(server.tookOver.server)}", no longer in ${listedName(server.tookOver.file)}${projectSuffix(server.tookOver)})`;
  };
  const lines = [
    ...bound.map((server) => ({ ...server, line: boundLine(server) })),
    ...rebound.map((server) => ({
      ...server,
      line: server.outOfDate
        ? OUT_OF_DATE_LINE(server.server, server.commandChanged === true)
        : `    ~ ${listedName(server.server)}: its command or arguments changed since it was bound; bound again`,
    })),
  ];
  printUnderConfigs(inConfigOrder(lines), (server) => server.line);
  console.log(`  ${lines.length} server(s) bound to their config entries.\n`);
}

/**
 * The servers that run through the wrapper and are not bound, under their
 * configs with why, then the count and what the lines are for.
 */
function printUnboundServers(servers: UnboundMcpServer[]): void {
  printUnderConfigs(servers, (server) => `    ? ${listedName(server.server)}: not bound: ${server.reason}`);
  console.log(`  ${servers.length} server(s) run through the wrapper but are not bound, so the wrapper does not start them. Each line above says what to change.\n`);
}

/**
 * What a copy's line says when protect-mcp could not replace its home
 * binding and could not store the old one back (see StoreBackFailure): the
 * bound entry's file and the write's error, that the store now holds a
 * binding no entry carries, and that neither the bound entry nor a copy of it
 * starts until protect-mcp runs again where that file can be written. It
 * never says the copy receives the secrets.
 */
const STORE_BACK_FAILED = (failed: StoreBackFailure): string =>
  `The binding could not be replaced: ${listedName(failed.file)} could not be written (${failed.error}), and the old binding could not be stored back, `
  + 'so the store now holds a binding that no entry carries. '
  + `Neither that entry nor a copy of it starts until \`${cliCommand('protect-mcp')}\` runs again where ${listedName(failed.file)} can be written.`;

/**
 * The servers that carry the binding of another entry, under their configs:
 * those whose home binding protect-mcp replaced, which no longer start, those
 * whose binding it could neither replace nor store back, which do not start
 * either, and the others, which receive that entry's secrets. Then the counts.
 */
function printCopiedBindings(servers: CopiedBindingMcpServer[]): void {
  const remove = `Remove this entry; to run the server here as well, add it again under a new name with its values and run \`${cliCommand('protect-mcp')}\`.`;
  printUnderConfigs(servers, (server) => {
    if (server.replaced) {
      return `    ? ${listedName(server.server)}: a copy of a bound entry: it carried the binding of ${boundEntryName(server.boundTo)}; the binding was replaced, and this entry no longer starts. ${remove}`;
    }
    if (server.storeBackFailed !== undefined) {
      return `    ? ${listedName(server.server)}: a copy of a bound entry: it carries the binding of ${boundEntryName(server.boundTo)}. ${STORE_BACK_FAILED(server.storeBackFailed)}`;
    }
    const gone = server.boundFile === undefined ? '' : ` ${server.boundFile}`;
    const failed = server.replaceError === undefined ? '' : ` The binding could not be replaced: ${server.replaceError}.`;
    return `    ? ${listedName(server.server)}: a copy of a bound entry: it carries the binding of ${boundEntryName(server.boundTo)}, so the wrapper gives it that server's secrets.${gone}${failed} ${remove}`;
  });
  const replaced = servers.filter((server) => server.replaced).length;
  const receiving = servers.filter((server) => !server.replaced && server.storeBackFailed === undefined).length;
  if (receiving > 0) console.log(`  ${receiving} server(s) are copies of a bound entry and receive its secrets.`);
  if (replaced > 0) console.log(`  ${replaced} copied binding(s) replaced; those copies no longer start.`);
  console.log();
}

/**
 * What protect-mcp says of a project-level config, found from the directory
 * it ran in, that holds the id of a home binding whose entry is in its file
 * (see BindingCopyFile): the binding replaced, or not with why, or the file
 * not readable for the id. It reaches every copy the wrapper's check refuses
 * from the directory protect-mcp runs in, and names a file it could not check
 * as that check does.
 */
const COPY_FILE_REPLACED = (entry: string): string =>
  `holds a copy of the binding of ${entry}; the binding was replaced, so the copy no longer starts. Remove the copy from this file.`;
const COPY_FILE_NOT_REPLACED = (entry: string, why: string): string =>
  `holds a copy of the binding of ${entry}, and the binding could not be replaced: ${why}. Neither that entry nor the copy starts from this directory while the copy is here.`;
const COPY_FILE_UNCHECKED = (entry: string, why: string): string =>
  `could not be checked for a copy of the binding of ${entry} (${why}), so the binding was not replaced.`;

/** The project-level configs found from this directory to hold a home binding's id, or not readable for it, each under its path. Then the count. */
function printBindingCopyFiles(files: BindingCopyFile[]): void {
  for (const found of files) {
    const entry = boundEntryName(found.boundTo);
    let said: string;
    if (found.unchecked !== undefined) said = COPY_FILE_UNCHECKED(entry, found.unchecked);
    else if (found.replaced) said = COPY_FILE_REPLACED(entry);
    else if (found.storeBackFailed !== undefined) said = `holds a copy of the binding of ${entry}. ${STORE_BACK_FAILED(found.storeBackFailed)}`;
    else said = COPY_FILE_NOT_REPLACED(entry, found.replaceError ?? 'unknown error');
    console.log(`  ${listedName(found.file)}`);
    console.log(`    ? ${said}`);
  }
  const replaced = files.filter((found) => found.replaced).length;
  if (replaced > 0) console.log(`  ${replaced} copied binding(s) replaced; those copies no longer start.`);
  console.log();
}

/**
 * The line for an entry protect-mcp re-pointed from another build's wrapper
 * to this build's: the entry now runs through this version's wrapper.
 */
const REPOINTED_LINE = (server: string): string => `    ~ ${listedName(server)}: now runs through this version's wrapper`;

/** The count under the re-pointed entries. */
const REPOINTED_COUNT = (count: number): string => `  ${count} server(s) now run through this version's wrapper.`;

/** The servers protect-mcp re-pointed to this build's wrapper, under their configs, then the count. */
function printRepointedServers(servers: RepointedMcpServer[]): void {
  printUnderConfigs(inConfigOrder(servers), (server) => REPOINTED_LINE(server.server));
  console.log(`${REPOINTED_COUNT(servers.length)}\n`);
}

/**
 * The binding lists of a protect-mcp run, each only when it has a server. The
 * re-pointed servers follow the ones bound this run and come before the ones
 * left not bound, so what changed is read before what is left.
 */
function printBindingLists(result: ProtectResult): void {
  if (result.bound.length > 0 || result.rebound.length > 0) printBoundServers(result.bound, result.rebound);
  if (result.repointed.length > 0) printRepointedServers(result.repointed);
  if (result.unbound.length > 0) printUnboundServers(result.unbound);
  if (result.copies.length > 0) printCopiedBindings(result.copies);
  if (result.copyFiles.length > 0) printBindingCopyFiles(result.copyFiles);
  printPins(result);
}

/** What a protect-mcp run did about the pins (see PinnedMcpServer), each list only when it has a server. */
function printPins(result: ProtectResult): void {
  const list = (pin: PinnedMcpServer['pin']) => result.pins.filter((entry) => entry.pin === pin);
  const print = (entries: PinnedMcpServer[], mark: string) => {
    for (const entry of entries) {
      console.log(`    ${mark} ${entry.client}/${listedName(entry.server)}${projectSuffix(entry)}`);
      for (const line of entry.lines) console.log(`        ${line}`);
    }
    console.log();
  };
  const [pinned, unpinnable, changed] = [list('pinned'), list('unpinnable'), list('changed')];
  if (pinned.length > 0) {
    console.log(`  ${pinned.length} server(s) pinned to the program they start:`);
    print(pinned, '+');
  }
  if (unpinnable.length > 0) {
    console.log(`  ${unpinnable.length} server(s) cannot be pinned, and start without a check of their program:`);
    print(unpinnable, '*');
  }
  if (changed.length > 0) {
    console.log(`  ${changed.length} server(s) do not start: their program is not the one they are pinned to:`);
    print(changed, '!');
    console.log(`  Look at each change. If you expect it, run ${MCP_PIN('<client>/<server>')}.\n`);
  }
  if (result.pinError !== undefined) console.log(`  No server was pinned: ${result.pinError}.\n`);
}

/** The command that pins a server again, as a line cites it. */
const MCP_PIN = (target: string): string => `\`${cliCommand(`mcp-pin ${target}`)}\``;

/**
 * The line under a project-level config protect-mcp leaves as it is, where
 * this run read it for the id of a home binding (see BindingCopyFile): it is
 * not rewritten, and it was checked for a copy of a binding.
 */
const PROJECT_LEVEL_CHECKED = '    ? not rewritten; checked for a copy of a binding: see mcp-status';

/** The line under a project-level config protect-mcp leaves as it is and did not read. */
const PROJECT_LEVEL_NOT_CHECKED = '    ? not checked: project-level config: see mcp-status';

/** Entries reordered so the ones under one config label are together, labels in the order first seen. */
function inConfigOrder<T extends { client: string; filePath: string; projectPath?: string; projectKey?: string }>(entries: T[]): T[] {
  const labels = [...new Set(entries.map((entry) => configLabel(entry)))];
  return labels.flatMap((label) => entries.filter((entry) => configLabel(entry) === label));
}

/** What protect-mcp reads from the process it runs in, for a caller to give in its place. */
export interface ProtectMcpDeps {
  /** Whether stdin is a terminal. With none, no one can answer a keychain prompt (see KeychainFirstCall). */
  stdinIsTTY?: boolean;
}

/**
 * The lines ahead of the first OS keychain call of a protect-mcp run: the
 * store this step uses, and with no terminal how long it has to answer; then
 * the stores a run with no one to answer a prompt can use instead.
 */
function printKeychainNotice(store: string, stdinIsTTY: boolean): void {
  console.log(stdinIsTTY
    ? `  This step stores secrets in the ${store}, which can ask for approval.`
    : `  This step stores secrets in the ${store}. No terminal is attached, so the run stops if the ${store} does not answer within ${UNATTENDED_FIRST_CALL_TIMEOUT_MS / 1000}s.`);
  console.log(`  A run with no one to answer can store elsewhere: --backend 1password, --backend vault or --backend gcp-sm, or \`${cliCommand('backend set local')}\` first for the encrypted file.\n`);
}

/**
 * The refusal of a protect-mcp run whose first OS keychain call no one
 * answered (KeychainNoAnswerError): what happened, what was left as it was,
 * then one line per fix.
 */
function printKeychainNoAnswer(err: KeychainNoAnswerError): void {
  console.error(`\n  The ${err.store} did not answer within ${err.timeoutMs / 1000}s, and no terminal is attached to answer a keychain prompt.`);
  console.error('  The run stopped there: nothing was stored, and no secret was moved out of an MCP config.\n');
  console.error(`  Fix:     run \`${cliCommand('protect-mcp')}\` in a terminal, where the ${err.store} can ask for approval`);
  console.error(`  Fix:     \`${cliCommand('protect-mcp --backend 1password')}\`, or --backend vault or --backend gcp-sm, stores in that backend`);
  console.error(`  Fix:     \`${cliCommand('backend set local')}\`, then \`${cliCommand('protect-mcp')}\`, stores in the encrypted local file\n`);
}

/** What a protect-mcp run asks of the first child of an OS keychain store (see KeychainFirstCall). */
function keychainFirstCall(stdinIsTTY: boolean): KeychainFirstCall {
  return { unattended: !stdinIsTTY, before: (store) => printKeychainNotice(store, stdinIsTTY) };
}

export async function runProtectMcp(args: string[], deps: ProtectMcpDeps = {}): Promise<number> {
  console.log('\n  Secretless MCP Protection\n');
  const stdinIsTTY = deps.stdinIsTTY ?? !!process.stdin.isTTY;

  const wrapperPath = getWrapperPath();

  // Parse --backend flag
  let backendType: SelectableBackendType | undefined;
  const backendIdx = args.indexOf('--backend');
  if (backendIdx !== -1 && args[backendIdx + 1]) {
    const val = args[backendIdx + 1];
    if (val === 'local' || val === 'keychain' || val === '1password' || val === 'vault' || val === 'gcp-sm') {
      backendType = val;
    } else {
      // Refused before any config is read, so EXIT_USAGE, as `setup` and
      // `backend set` refuse a backend type they do not take (#471).
      console.error(`  Unknown backend type: ${escapeForDisplay(val)}. Use 'local', 'keychain', '1password', 'vault', or 'gcp-sm'.\n`);
      return EXIT_USAGE;
    }
  }

  try {
    const result = await protectMcp({ wrapperPath, backendType, firstCall: keychainFirstCall(stdinIsTTY) });
    const { unparsed, unchecked, sharedName, refusedName, unmoved, projectLevel } = result;
    const notChecked = () => {
      if (sharedName.length > 0) {
        printSharedNameServers(sharedName);
      }
      if (refusedName.length > 0) {
        printRefusedNameServers(refusedName);
      }
      if (unmoved.length > 0) {
        printUnmovedServers(unmoved);
      }
      if (unchecked.length > 0) {
        let servers = 0;
        for (const config of unchecked) {
          console.log(`  ${configLabel(config)}`);
          printUncheckedServers(config.servers);
          console.log();
          servers += config.servers.length;
        }
        printUncheckedFix(servers, 'protect-mcp');
      }
      if (unparsed.length > 0) {
        printUnparsedConfigs(unparsed, 'not checked');
        printUnparsedFix(unparsed.length, 'the servers in them were not checked', 'protect-mcp');
      }
      // A project-level config is left as it is, so `mcp-status` is where its servers are listed.
      if (projectLevel.length > 0) {
        for (const config of projectLevel) {
          console.log(`  ${configLabel(config)}`);
          console.log(config.checkedForCopy ? PROJECT_LEVEL_CHECKED : PROJECT_LEVEL_NOT_CHECKED);
          console.log();
        }
        console.log(`  ${projectLevel.length} project-level config(s) were not checked, so no secret in them was encrypted.`);
        console.log("  protect-mcp would write this machine's wrapper path into them, and these files are usually committed.");
        console.log(`  Run \`${cliCommand('mcp-status')}\` to list their servers.\n`);
      }
    };

    if (result.clientsScanned === 0) {
      if (unparsed.length > 0 || projectLevel.length > 0) {
        notChecked();
        return 0;
      }
      printNoConfigFound();
      return 0;
    }

    console.log(`  Scanned ${result.clientsScanned} client(s)\n`);

    if (result.secretsFound === 0) {
      // A server left in plaintext because its name is taken or refused, or
      // because its secrets were not moved into the store its wrapper reads
      // from, was found with secrets in it, so none of the lines below is
      // true of it.
      if (sharedName.length > 0 || refusedName.length > 0 || unmoved.length > 0) {
        console.log('  No plaintext secrets were encrypted.\n');
        printBindingLists(result);
        notChecked();
        return 0;
      }
      // "Already clean." covers every server in every config, so it is not
      // printed over a config, or a part of a server entry, that was not read.
      if (unchecked.length > 0) {
        console.log('  No plaintext secrets found in the parts of the MCP configs that were read.\n');
        printBindingLists(result);
        notChecked();
        return 0;
      }
      if (unparsed.length > 0) {
        console.log('  No plaintext secrets found in the MCP configs that were read.\n');
        printBindingLists(result);
        notChecked();
        return 0;
      }
      if (projectLevel.length > 0) {
        console.log('  No plaintext secrets found in the MCP configs that were checked.\n');
        printBindingLists(result);
        notChecked();
        return 0;
      }
      console.log('  No plaintext secrets found in MCP configs. Already clean.\n');
      printBindingLists(result);
      return 0;
    }

    for (const server of result.servers) {
      console.log(`  + ${server.client}/${server.server}`);
      for (const key of server.secretKeys) {
        console.log(`      ${listedName(key)} (encrypted)`);
      }
    }
    console.log();

    console.log(`  ${result.secretsFound} secret(s) encrypted across ${result.serversProtected} server(s).`);
    if (result.alreadyProtected > 0) {
      console.log(`  ${result.alreadyProtected} server(s) already protected.`);
    }
    console.log();
    printBindingLists(result);
    notChecked();
    // Show injection warnings from NanoMind guard (if available)
    if (result.injectionWarnings.length > 0) {
      console.log(`  WARNING: ${result.injectionWarnings.length} potential prompt injection(s) detected:\n`);
      for (const w of result.injectionWarnings) {
        console.log(`    ! ${w.client}/${w.server} -> ${listedName(w.key)}`);
        console.log(`      Type: ${w.injectionType} (${w.severity})`);
      }
      console.log();
      console.log('  Review these env vars. They may contain injected instructions');
      console.log('  that could manipulate AI tool behavior.\n');
    }

    // Only while every server that runs through the wrapper is bound: the
    // wrapper starts no other. A replaced binding, or one neither replaced
    // nor stored back, changes which entries start, and so does a program
    // that is not the pinned one.
    const startsChanged = result.copies.some((copy) => copy.replaced || copy.storeBackFailed !== undefined)
      || result.copyFiles.some((found) => found.replaced || found.storeBackFailed !== undefined)
      || result.pins.some((entry) => entry.pin === 'changed') || result.pinError !== undefined;
    if (result.unbound.length === 0 && !startsChanged) {
      console.log('  Protected servers start as before.');
    }
    console.log(`  Run \`${cliCommand('mcp-status')}\` to check status anytime.`);
    console.log(`  Run \`${cliCommand('mcp-unprotect')}\` to restore originals.\n`);
    return 0;
  } catch (err) {
    if (err instanceof KeychainNoAnswerError) {
      printKeychainNoAnswer(err);
      return 1;
    }
    console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

/** The backends the wrapper takes as --backend (parseArgs in mcp-wrapper.ts). */
const WRAPPER_BACKENDS = ['local', 'keychain', '1password', 'vault', 'gcp-sm'];

/**
 * The store a wrapped entry's wrapper reads, built from the entry's args as
 * the wrapper builds it: its --backend or the configured backend, and its
 * --vault-dir and --vault-key or their defaults. Undefined where the wrapper
 * stops before it reads a binding: an unknown --backend, or a local store
 * whose directory is missing, which is not created here (building the local
 * backend writes into it). One vault is built per store.
 */
function wrapperVault(read: WrapperArgv, vaults: Map<string, McpVault>): McpVault | undefined {
  if ((read.values.get('--backend') ?? []).some((value) => !WRAPPER_BACKENDS.includes(value))) return undefined;
  const home = os.homedir();
  let vaultDir = wrapperFlag(read, '--vault-dir') ?? '';
  let vaultKey = wrapperFlag(read, '--vault-key') ?? '';
  if (vaultDir && !vaultKey) vaultKey = `${home}-secretless-${process.env.USER ?? 'default'}`;
  if (!vaultDir) vaultDir = path.join(home, '.secretless-ai', 'mcp-vault');
  const backendType = wrapperFlag(read, '--backend') || resolveBackendType();
  if (backendType === 'local' && !fs.existsSync(vaultDir)) return undefined;
  const store = JSON.stringify([backendType, vaultDir, vaultKey]);
  let vault = vaults.get(store);
  if (!vault) {
    vault = new McpVault({ storeDir: vaultDir, ...(vaultKey ? { key: vaultKey } : {}), backendType });
    vaults.set(store, vault);
  }
  return vault;
}

/** The pair a wrapped entry's wrapper reads its secrets by, and the store it reads them from. */
interface WrapperRead {
  read: WrapperArgv;
  client: string;
  server: string;
  vault: McpVault;
}

/**
 * What a wrapped entry's wrapper reads, or undefined where the wrapper stops
 * before it reads anything: no command after its `--`, an empty --client or
 * --server, or no store (see wrapperVault).
 */
function wrapperRead(entry: McpServerEntry, vaults: Map<string, McpVault>): WrapperRead | undefined {
  const read = readWrapperArgv(entry.args);
  const client = wrapperFlag(read, '--client') ?? '';
  const server = wrapperFlag(read, '--server') ?? '';
  if (read.child === undefined || !client || !server) return undefined;
  const vault = wrapperVault(read, vaults);
  return vault ? { read, client, server, vault } : undefined;
}

/**
 * What mcp-status reports for a wrapped entry whose wrapper checks its
 * binding: its state, from the binding stored for the pair it reads, read for
 * every such entry, and the entry's place (bindingState); and whether the
 * wrapper starts it, from checkStart, the function the wrapper runs before it
 * starts a server, with this process's directory as the start directory.
 * `start` is absent where the wrapper stops before those checks, and `error`
 * is the store's error where reading it failed (the wrapper then starts
 * nothing either). `owned` is whether this secretless home stored the
 * binding, or none is stored (see ownsBinding; `homeId` is this home's id,
 * read once, or undefined where it holds none that can be read). `backend`
 * is the backend of the store the wrapper reads, where it reads one.
 * `unsupported`: the wrapper reads the configured backend, and the config
 * names one this version does not implement (#182): the binding was not read.
 */
type WrappedStatus = { error: string } | { unsupported: UnsupportedBackend } | { state: McpBindingState; start?: McpStartVerdict; owned: boolean; backend?: string };

/**
 * Where a relative path of an entry's command is read from, for an entry a
 * home config keeps for one project: that project, where a client starts it
 * and where protect-mcp and mcp-pin pinned it from (pinnedCommand), not the
 * directory mcp-status runs in.
 */
function projectOfEntry(config: McpConfigFile): { programDir?: string } {
  return config.projectKey !== undefined && path.isAbsolute(config.projectKey) ? { programDir: config.projectKey } : {};
}

async function wrappedStatus(
  config: McpConfigFile,
  entry: McpServerEntry,
  vaults: Map<string, McpVault>,
  homeId: string | undefined,
): Promise<WrappedStatus> {
  let reads: WrapperRead | undefined;
  try {
    reads = wrapperRead(entry, vaults);
  } catch (err) {
    if (err instanceof UnsupportedBackendError) return { unsupported: err.info };
    throw err;
  }
  if (!reads?.read.child) return { state: bindingState(undefined, config, entry), owned: true };
  try {
    const record = await reads.vault.getBinding(reads.client, reads.server);
    const owned = record === undefined || ownsBinding(reads.vault.backendName, record, homeId);
    const start = await checkStart(
      reads.vault,
      {
        client: reads.client,
        server: reads.server,
        binding: wrapperFlag(reads.read, '--binding'),
        command: reads.read.child.command,
        args: reads.read.child.args,
      },
      { startDir: process.cwd(), env: { ...process.env, ...entry.env }, ...projectOfEntry(config) },
    );
    return { state: bindingState(record, config, entry), start, owned, backend: reads.vault.backendName };
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * State (a) in a project-level config protect-mcp does not rewrite: the
 * fifth state. Whether the entry starts is the clause's, not this state's.
 */
const NOT_REWRITTEN_STATE = 'runs through the wrapper from a config protect-mcp does not rewrite, so it is never bound';

/**
 * State (c): the entry is at the place its pair's binding names, and carries
 * no binding or another one. It never names that place as another entry.
 */
const STALE_ID_STATE = 'protected, but it does not carry the binding stored for it';

/**
 * The state of a wrapped entry whose pair's binding protect-mcp in another
 * secretless home stored (see ownsBinding), in place of the state words,
 * whatever the entry's place and id: it never names the file that binding
 * names, which is a path on that machine. The launch verdict beside it is
 * checkStart's, which this does not change: the wrapper never reads which
 * home stored a binding.
 */
export const ANOTHER_MACHINE_STATE = 'the secrets it reads were bound by protect-mcp on another machine, or on this one before ~/.secretless-ai was replaced';

/**
 * The launch clause for such an entry that the wrapper starts at a place
 * other than the one its binding names: it starts with the secrets bound
 * there.
 */
export const ANOTHER_MACHINE_STARTS = 'and the wrapper starts it with the secrets stored for that binding';
/** The verdict clause beside the state above when nothing else is named: the wrapper never reads which machine stored a binding, so the state is not why it does not start. */
export const ANOTHER_MACHINE_DOES_NOT_START = 'and the wrapper does not start it';

/**
 * The clause for an entry the wrapper's last check refuses: no secret is
 * stored under the pair it reads.
 */
const EMPTY_PAIR = 'no secret is stored for the pair it reads';

/**
 * The clause for a copy of another entry whose command or arguments are not
 * the ones that entry was bound with.
 */
const COPY_OTHER_COMMAND = 'its command or arguments are not the ones that entry was bound with';

/** The command each fix line names, and the end of the line for an entry protect-mcp re-points (REPOINTS). */
const PROTECT_MCP = (): string => `\`${cliCommand('protect-mcp')}\``;

/**
 * The end of the line for an entry on another build's wrapper in a config
 * protect-mcp rewrites, which protect-mcp re-points to this build's: the
 * command that does it, then what it does.
 */
const REPOINTS = (): string => `; ${PROTECT_MCP()} re-points it to this version's wrapper`;

/**
 * The end of that line for an entry in a config protect-mcp does not
 * rewrite, which it therefore does not re-point.
 */
const NOT_REWRITTEN_NO_REPOINT = '; protect-mcp does not rewrite this config, so it does not re-point it';

/**
 * The end of that line for an entry in a config protect-mcp rewrites, on a
 * wrapper that reads a version, where this build's own version could not be
 * read: the two versions cannot be compared, so protect-mcp does not
 * re-point it.
 */
const OWN_VERSION_UNREAD_NO_REPOINT = "; this build's own version could not be read, so protect-mcp does not re-point it";

/**
 * The line for an entry whose wrapper reads a version below the first that
 * checks bindings: the entry is protected, and that wrapper makes none of the
 * checks checkStart runs, so no start clause is computed. `ending` is what
 * protect-mcp does about it (see repointEnding).
 */
const OLD_WRAPPER_LINE = (server: string, ending: string): string =>
  `    ? ${listedName(server)}: protected, but it runs through a wrapper that does not check its binding${ending}`;

/**
 * The line for an entry whose wrapper's version could not be read: a bare
 * name, a path that does not exist, or a wrapper that reads none. The entry
 * is protected, and no start clause is computed. `ending` is what
 * protect-mcp does about it (see repointEnding).
 */
const UNREAD_WRAPPER_LINE = (server: string, ending: string): string =>
  `    ? ${listedName(server)}: protected, but it runs through a wrapper whose version could not be read${ending}`;

/**
 * The end of the line for an entry on a wrapper that does not check its
 * binding, by what protect-mcp does about it: in a config it does not
 * rewrite, it does not re-point it; in one it rewrites, it re-points it as
 * repointsToThisBuild decides, and where it does not because this build's
 * own version could not be read to compare with the version the wrapper
 * reads, the line says so. Any other case has no end: the line never gives
 * the not-rewritten reason for an entry in a config protect-mcp rewrites.
 */
function repointEnding(rewritten: boolean, theirs: WrapperBuild, command: string, wrapperPath: string, version: string | null): string {
  if (!rewritten) return NOT_REWRITTEN_NO_REPOINT;
  if (repointsToThisBuild(command, wrapperPath, version)) return REPOINTS();
  if (theirs.build === 'version' && (version === null || !isVersion(version))) return OWN_VERSION_UNREAD_NO_REPOINT;
  return '';
}

/**
 * The footer under the entries when a home binding was found in a copy from
 * this directory (checkLaunchPlace's copy-found), in a config protect-mcp
 * rewrites or in one it does not: protect-mcp, run in this directory,
 * replaces each such binding, since it runs the same check from where it
 * runs. This footer takes the protect-mcp words.
 */
const HOME_COPY_FOOTER = (): string =>
  `  Run ${PROTECT_MCP()} in this directory to replace each home binding found in a copy from here; each copy then no longer starts.`;

/**
 * The footer after the configs when the secretless home's id file holds no
 * id or could not be read, and an entry above was printed with
 * ANOTHER_MACHINE_STATE: while the id cannot be read, no binding in a store
 * several machines read is this home's (see ownsBinding). `backend` is the
 * backend of the store the first such entry reads. An absent file gets no
 * footer: no binding was stored with this ~/.secretless-ai, so that state is
 * true of each.
 */
const HOME_ID_FOOTER = (error: BindingHomeIdError, backend: string): string => {
  const file = listedName(error.file);
  return error.problem.kind === 'malformed'
    ? `${file} does not hold an id protect-mcp wrote, so each binding in the ${backend} backend is shown above as stored on another machine or with an earlier ~/.secretless-ai. `
      + `If you have a copy of ~/.secretless-ai from before, restore ${file} from it; otherwise remove ${file} and run \`${cliCommand('protect-mcp')}\` again.`
    : `${file} could not be read (${error.problem.code}), so each binding in the ${backend} backend is shown above as stored on another machine or with an earlier ~/.secretless-ai. `
      + `Once ${file} can be read, run \`${cliCommand('mcp-status')}\` again.`;
};

/**
 * The fix lines under an entry in a config protect-mcp rewrites: what
 * protect-mcp does for its binding, from its own plan (planMcpBindings), so
 * the line names what it then does: bind, leave with a reason, report a copy.
 * A bound entry has none.
 */
const FIX_BIND = (): string => `      ${PROTECT_MCP()} binds it.`;
const FIX_REBIND = (): string => `      ${PROTECT_MCP()} binds it again with its command as it is now.`;
const FIX_STALE = (): string => `      ${PROTECT_MCP()} writes its binding into it again.`;
const FIX_LEFT = (reason: string): string => `      ${PROTECT_MCP()} leaves it not bound: ${reason}`;
const FIX_COPY = (entry: string): string => `      ${PROTECT_MCP()} reports it as a copy of ${entry} and writes nothing for it.`;
const FIX_REPLACE = (entry: string): string => `      ${PROTECT_MCP()} replaces the binding of ${entry}; this entry then no longer starts.`;

/**
 * The line after the entries when protect-mcp's plan could not be read, so
 * no fix line is printed.
 */
const PLAN_UNREAD = (why: string): string =>
  `  What protect-mcp would do for each entry could not be read (${why}); run ${PROTECT_MCP()} to see it.`;

/** The fix line for a plan, or undefined for a bound entry. */
function fixLine(fix: McpBindingFix): string | undefined {
  switch (fix.kind) {
    case 'bound':
      return undefined;
    case 'bind':
      return FIX_BIND();
    case 'rebind':
      return FIX_REBIND();
    case 'stale':
      return FIX_STALE();
    case 'left':
      return FIX_LEFT(fix.reason);
    case 'copy':
      return FIX_COPY(boundEntryName(fix.boundTo));
    case 'replace':
      return FIX_REPLACE(boundEntryName(fix.boundTo));
  }
}

/** What a state says of an entry, before the clause. */
function stateWords(state: McpBindingState): string {
  switch (state.state) {
    case 'unbound':
      return 'protected, not bound';
    case 'not-rewritten':
      return NOT_REWRITTEN_STATE;
    case 'elsewhere':
      return state.carriesRecordId
        ? `carries the binding of the entry for ${boundEntryName(state.binding)}`
        : `the secrets it reads are bound to the entry for ${boundEntryName(state.binding)}`;
    case 'stale-id':
      return STALE_ID_STATE;
    case 'command-changed':
      return 'protected, but its command or arguments changed since it was bound';
    case 'bound':
      return 'protected and bound';
  }
}

/**
 * The plaintext secrets `mcp-status` counts for each server: each value in
 * its env, in the config's text, that the rule `scan` reports by calls a
 * literal (src/mcp/env-secrets.ts). An empty value, a whole-value expansion
 * and a placeholder are not counted, and a key written twice counts each of
 * its values. A config's text is read once. A server is never counted lower
 * than its parsed env holds literals, so a file that cannot be read again is
 * counted from that.
 */
class LiteralSecretCounts {
  private readonly byFile = new Map<string, Map<string, number> | undefined>();

  count(config: McpConfigFile, server: McpServerEntry): number {
    const parsed = Object.entries(server.env).filter(([key, value]) => envSecretKind(key, value) === 'literal').length;
    const inText = this.countsIn(config.filePath)?.get(serverKey(config.projectKey, server.name)) ?? 0;
    return Math.max(parsed, inText);
  }

  private countsIn(filePath: string): Map<string, number> | undefined {
    if (!this.byFile.has(filePath)) {
      let counts: Map<string, number> | undefined;
      try {
        counts = new Map();
        for (const secret of mcpEnvSecrets(fs.readFileSync(filePath, 'utf-8'), { projectMaps: true })) {
          if (secret.kind !== 'literal') continue;
          const key = serverKey(secret.projectKey, secret.server);
          counts.set(key, (counts.get(key) ?? 0) + 1);
        }
      } catch {
        counts = undefined;
      }
      this.byFile.set(filePath, counts);
    }
    return this.byFile.get(filePath);
  }
}

/** A server's key among the counts of one file: its project key under `projects`, if any, and its name. */
function serverKey(projectKey: string | undefined, server: string): string {
  return JSON.stringify([projectKey ?? null, server]);
}

/**
 * The lines on a wrapped entry's program: `pinned`, `changed`, `unpinned` or
 * `cannot be pinned`, with what it is pinned to, what changed, or why not.
 */
function pinLines(config: McpConfigFile, server: McpServerEntry): string[] {
  const command = pinnedCommand(config, server);
  if (command === undefined) return [];
  try {
    const check = checkPin(secretlessHome(), pinnedEntry(config, server), command);
    switch (check.pin) {
      case 'pinned': {
        const { notCompared } = check.program;
        return [
          ...programLines(check.program).map((line) => `program pinned: ${line}`),
          ...(notCompared.length > 0 ? [`not compared: ${notCompared.join('; ')}`] : []),
        ];
      }
      case 'changed':
        return ['program changed since it was pinned:', ...check.differences.map((line) => `  ${line}`)];
      case 'unpinned':
        return [`program unpinned: ${PROTECT_MCP()} pins it`];
      case 'unpinnable':
        return [`program cannot be pinned: ${check.why}`];
    }
  } catch (err) {
    if (err instanceof PinsFileError) return [`program not compared: ${err.message}`];
    // Whatever else stops one entry's program being worked out is said on its
    // line, so the entries after it are still reported. The error is named by
    // its kind only: its message could quote an argument of the server.
    return [`program not compared: what its command starts could not be worked out (${escapeForDisplay(err instanceof Error ? err.name : 'unknown error')})`];
  }
}

/**
 * `mcp-status --history`: each start the wrapper recorded, oldest first. Exit
 * 1 when a part of the record could not be read, so a short list is never
 * taken for the whole one.
 */
export function runMcpHistory(): number {
  const dataDir = secretlessHome();
  const { records, unreadLines, unreadFiles } = readHistory(dataDir);
  console.log('\n  Secretless MCP History\n');
  for (const record of records) {
    const project = record.project === undefined ? '' : `, project ${listedName(record.project)}`;
    console.log(`  ${listedName(record.time)}  ${listedName(`${record.client}/${record.server}`)}`);
    console.log(`      config:  ${listedName(record.config)}${project}`);
    console.log(`      secrets: ${record.secrets.map(listedName).join(', ')}`);
    for (const file of record.program) console.log(`      program: ${listedName(file.path)} ${listedName(file.sha256)}`);
    for (const pkg of record.packages) console.log(`      package: ${listedName(`${pkg.name}@${pkg.version}`)}`);
    const why = typeof record.unpinnable === 'string' ? `: ${listedName(record.unpinnable)}` : '';
    console.log(`      pin:     ${listedName(record.pin)}${why}`);
  }
  if (records.length > 0) console.log();
  console.log(records.length === 0 && unreadLines === 0 && unreadFiles.length === 0
    ? '  No start is recorded.'
    : `  ${records.length} start(s) recorded.`);
  console.log(`  The record is ${listedName(path.join(dataDir, HISTORY_FILE))}. It holds names, never a value.\n`);
  if (unreadLines > 0) console.log(`  ? ${unreadLines} line(s) of the record are not a start and were not shown.\n`);
  for (const { file, why } of unreadFiles) console.log(`  ? ${listedName(file)} was not shown: ${why}.\n`);
  return unreadLines > 0 || unreadFiles.length > 0 ? 1 : 0;
}

/**
 * `mcp-pin <server>`, `mcp-pin <client>/<server>` or `mcp-pin --all`: pin the
 * servers named to the program each one's command names now, whatever they
 * were pinned to. Exit 1 when none has the name, or one could not be pinned.
 */
export function runMcpPin(args: string[]): number {
  const all = args.includes('--all');
  const targets = args.filter((arg) => arg !== '--all');
  if (all ? targets.length > 0 : targets.length !== 1) {
    console.error('\n  mcp-pin takes one server, or --all. Nothing was pinned.');
    console.error(`  Usage: ${cliCommand('mcp-pin <client>/<server>')}\n`);
    return EXIT_USAGE;
  }
  console.log('\n  Secretless MCP Pin\n');
  const { configs, unparsed } = discoverMcpConfigsDetailed();
  const entries = configs
    .filter(rewrittenByProtectMcp)
    .flatMap((config) => config.servers.map((server) => ({ config, server, command: pinnedCommand(config, server) })))
    .filter(({ config, server }) => all || targets[0] === server.name || targets[0] === `${config.client}/${server.name}`);
  let failed = 0;
  let pinned = 0;
  try {
    for (const { config, server, command } of entries) {
      const label = `${listedName(`${config.client}/${server.name}`)} (${listedName(config.filePath)})${projectSuffix(config)}`;
      if (command === undefined) {
        // With --all, a server that was never protected is not one to pin.
        if (all) continue;
        console.log(`  ? ${label}: not protected, so there is no start to check. Run ${PROTECT_MCP()} first.`);
        failed++;
        continue;
      }
      const check = pinEntry(secretlessHome(), pinnedEntry(config, server), command, 'always');
      if (check.program.unpinnable !== undefined) {
        console.log(`  ? ${label}: not pinned: ${check.program.unpinnable}`);
        failed++;
        continue;
      }
      pinned++;
      if (check.pin === 'changed') {
        console.log(`  + ${label}: pinned again`);
        for (const line of check.differences) console.log(`      ${line}`);
      } else {
        console.log(`  + ${label}: ${check.written ? 'pinned' : 'pinned already'}`);
        for (const line of programLines(check.program)) console.log(`      ${line}`);
      }
    }
  } catch (err) {
    console.error(`\n  Error: ${err instanceof PinsFileError ? err.message : `the pinned programs could not be written: ${escapeForDisplay(err instanceof Error ? err.message : String(err))}`}\n`);
    return 1;
  }
  if (pinned + failed === 0) {
    console.log(all ? '  No protected server was found.' : `  No server is named ${listedName(targets[0])} in the configs protect-mcp rewrites.`);
    failed++;
  }
  console.log();
  if (unparsed.length > 0) printUnparsedConfigs(unparsed, 'not read');
  return failed > 0 || unparsed.length > 0 ? 1 : 0;
}

export async function runMcpStatus(): Promise<number> {
  console.log('\n  Secretless MCP Status\n');

  // Report where secrets actually go, matching `backend` and `secret list`.
  // A config naming a backend this version does not implement is shown as
  // that: every config is still read and every plaintext secret still
  // counted, the bindings a wrapped entry reads from the store are not, and
  // the exit code is 1, never the 0 of a run that checked (#182).
  const unsupported = unsupportedBackend();
  const backend = unsupported ? describeUnsupportedBackend(unsupported) : effectiveBackendName(resolveBackendType());
  console.log(`  Backend: ${backend}\n`);
  // Wrapped entries whose binding was not read for that reason.
  let unreadBindings = 0;
  const notRead = (): void => {
    if (unsupported) console.log(`  ${notReadLine(unsupported, 'stored bindings not read', unreadBindings)}. Run \`${cliCommand('backend set local')}\` to replace the config.\n`);
  };

  const discovery = discoverMcpConfigsDetailed();
  const { configs, unparsed } = discovery;

  if (configs.length === 0 && unparsed.length === 0) {
    printNoConfigFound();
    notRead();
    return unsupported ? 1 : 0;
  }

  let protectedCount = 0;
  let exposedCount = 0;
  let uncheckedCount = 0;
  // Exposed servers in the project-level configs protect-mcp leaves as they are.
  let leftExposedCount = 0;
  const leftExposedFiles = new Set<string>();
  // Wrapped entries the wrapper does not start, by why: not bound (no binding,
  // another entry's binding, or a changed command), or in a project-level
  // config protect-mcp does not rewrite; and those it starts with another
  // entry's secrets.
  let notBoundCount = 0;
  let otherEntryCount = 0;
  let projectLevelCount = 0;
  // Entries the wrapper does not start because their program changed since it was pinned.
  let changedCount = 0;
  const projectLevelFiles = new Set<string>();
  // Bound entries the wrapper does not start from this directory (see
  // checkLaunchPlace), by the scope of their binding; not one whose project
  // directory or config could not be resolved, which starts from none.
  const placeRefused = { home: 0, project: 0 };
  // Of those, the entries of a home binding found in a copy from here, which
  // protect-mcp run here replaces.
  let homeCopies = 0;
  const vaults = new Map<string, McpVault>();
  // Which build of the wrapper an entry runs through, read as protect-mcp's
  // re-point reads it: a start clause is computed only for a wrapper that
  // checks its binding.
  const wrapperPath = getWrapperPath();
  const version = packageVersionAbove(__dirname);
  // What protect-mcp does for the binding of each wrapped entry in the
  // configs it rewrites: the fix each line names. Its plan reads the store
  // and the backups, and writes nothing.
  let fixes = new Map<McpServerEntry, McpBindingFix>();
  let planError: string | undefined;
  try {
    fixes = await planMcpBindings({ wrapperPath }, discovery);
  } catch (err) {
    planError = err instanceof Error ? err.message.split('\n')[0] : String(err);
  }
  // The secretless home's id, read once and never created here: an entry
  // whose binding another home stored has its own state (see wrappedStatus).
  // A file that could not be used is named once after the configs when an
  // entry was printed with that state (HOME_ID_FOOTER).
  const homeIdRead = readBindingHomeId(path.join(os.homedir(), '.secretless-ai'));
  const homeId = homeIdRead.state === 'present' ? homeIdRead.id : undefined;
  // The backend of the store the first entry printed with that state reads.
  let anotherMachineBackend: string | undefined;
  // The literal secrets in each server's env, read from each config's text once.
  const literals = new LiteralSecretCounts();

  for (const config of configs) {
    console.log(`  ${configLabel(config)}`);
    // A server with a part that could not be read is never listed as clean or
    // protected: a plaintext secret in that part was not looked for.
    const unchecked = new Set(config.unchecked.map((server) => server.name));
    // Names are written as escapes where they hold a control character: a
    // project-level config arrives with the repository it is in.
    for (const server of config.servers) {
      // The env of a server that runs through the wrapper is classified too:
      // the wrapper does not take a value out of the file, so a plaintext
      // secret added to its env stays on disk. A secret counts when its value
      // is a literal by the rule `scan` reports one by (src/mcp/env-secrets.ts),
      // each occurrence in the file.
      const secretCount = literals.count(config, server);
      const name = listedName(server.name);
      if (secretCount > 0) {
        console.log(`    ! ${name}: EXPOSED (${secretCount} plaintext secret(s))`);
        if (rewrittenByProtectMcp(config)) {
          exposedCount++;
        } else {
          leftExposedCount++;
          leftExposedFiles.add(config.projectPath ?? config.filePath);
        }
      } else if (unchecked.has(server.name)) {
        // Neither protected nor clean: the line printUncheckedServers writes
        // below names the part of its entry that was not read.
      } else if (server.alreadyProtected) {
        protectedCount++;
        const rewritten = rewrittenByProtectMcp(config);
        const notStartedHere = () => {
          if (rewritten) return;
          projectLevelCount++;
          projectLevelFiles.add(config.projectPath ?? config.filePath);
        };
        // Read only for a wrapper that compares it (see checkStart).
        let program: string[] = [];
        const theirs = wrapperBuild(server.command, wrapperPath);
        if (!wrapperChecksBinding(theirs, version)) {
          // The wrapper this entry runs makes none of the checks checkStart
          // runs, so no start clause is computed for it.
          const ending = repointEnding(rewritten, theirs, server.command, wrapperPath, version);
          console.log(theirs.build === 'unread' ? UNREAD_WRAPPER_LINE(server.name, ending) : OLD_WRAPPER_LINE(server.name, ending));
        } else {
          // The state comes from the record and the entry's place; whether the
          // wrapper starts the entry comes from checkStart, the function the
          // wrapper runs, so the two never disagree on it.
          const status = await wrappedStatus(config, server, vaults, homeId);
          if ('unsupported' in status) {
            console.log(
              `    ? ${name}: protected, but its binding was not read: backend ${escapeForDisplay(status.unsupported.name)} is not supported by this version, so the wrapper does not start it`,
            );
            unreadBindings++;
            notStartedHere();
          } else if ('error' in status) {
            console.log(
              `    ? ${name}: protected, but its binding could not be read (${escapeForDisplay(status.error)}), so the wrapper does not start it`,
            );
            notStartedHere();
          } else {
            const { state, start, owned } = status;
            // A binding another secretless home stored has its own state, in
            // place of the state words; the launch verdict is checkStart's.
            const words = owned ? stateWords(state) : ANOTHER_MACHINE_STATE;
            if (!owned && anotherMachineBackend === undefined) anotherMachineBackend = status.backend;
            if (start?.starts) {
              if (state.state === 'bound') {
                console.log(`    + ${name}: ${words}`);
              } else {
                console.log(`    ? ${name}: ${words}, ${owned ? "so the wrapper starts it with that entry's secrets" : ANOTHER_MACHINE_STARTS}`);
                otherEntryCount++;
              }
            } else if (start !== undefined && 'place' in start) {
              console.log(`    ? ${name}: ${words}, but ${placeState(start.place)}, so the wrapper does not start it`);
              if (start.place.refused === 'project-unresolved') {
                // It starts from no directory, and is no copy to remove: no place footer counts it.
                notStartedHere();
              } else {
                placeRefused[start.binding.scope]++;
                // protect-mcp replaces only a home binding this secretless
                // home stored, so the footer that says it does counts no other.
                if (owned && start.binding.scope === 'home' && start.place.refused === 'copy-found') homeCopies++;
              }
            } else if (start !== undefined && 'changed' in start) {
              console.log(`    ! ${name}: ${words}, but its program is not the one it is pinned to, so the wrapper does not start it`);
              changedCount++;
            } else if (state.state === 'not-rewritten') {
              console.log(`    ? ${name}: ${words} and the wrapper does not start it`);
              notStartedHere();
            } else {
              const empty = start !== undefined && 'empty' in start;
              // The copy clause names the entry the state words name, so a
              // binding another home stored, whose state names none, has none.
              const copyCommand = owned && state.state === 'elsewhere' && state.carriesRecordId
                && start !== undefined && 'launch' in start && start.launch.refused === 'other-command';
              const but = empty ? `, but ${EMPTY_PAIR}` : copyCommand ? `, but ${COPY_OTHER_COMMAND}` : '';
              console.log(`    ? ${name}: ${words}${but}, ${!owned && but === '' ? ANOTHER_MACHINE_DOES_NOT_START : 'so the wrapper does not start it'}`);
              // A bound entry with no secret stored is bound: its line says why it does not start.
              if (rewritten && !(empty && state.state === 'bound')) notBoundCount++;
              notStartedHere();
            }
          }
          if (rewritten) program = pinLines(config, server);
        }
        // What protect-mcp does for its binding, in a config it rewrites.
        const fix = rewritten ? fixes.get(server) : undefined;
        const fixText = fix === undefined ? undefined : fixLine(fix);
        if (fixText !== undefined) console.log(fixText);
        for (const line of program) console.log(`        ${line}`);
      } else {
        console.log(`    * ${name}: clean (no secrets in env)`);
      }
    }
    printUncheckedServers(config.unchecked);
    uncheckedCount += config.unchecked.length;
    console.log();
  }

  // A config that could not be parsed is never reported as clean or absent:
  // its servers, and any plaintext secrets in them, were not checked.
  printUnparsedConfigs(unparsed, 'not checked');
  if (planError !== undefined && !unsupported) console.log(`${PLAN_UNREAD(escapeForDisplay(planError))}\n`);
  notRead();
  if (homeIdRead.state === 'unusable' && anotherMachineBackend !== undefined) {
    console.log(`  ${HOME_ID_FOOTER(homeIdRead.error, anotherMachineBackend)}\n`);
  }

  if (exposedCount > 0) {
    console.log(`  Run \`${cliCommand('protect-mcp')}\` to encrypt exposed secrets.\n`);
  } else if (protectedCount > 0 && !unsupported) {
    console.log(`  All protected servers use the ${backend} backend for secret storage.\n`);
  }
  if (notBoundCount > 0) {
    console.log(`  ${notBoundCount} protected server(s) are not bound, so the wrapper does not start them.`);
    console.log(
      `  Run \`${cliCommand('protect-mcp')}\` to bind the entries it protected; it names each entry it cannot bind, and why.\n`,
    );
  }
  if (changedCount > 0) {
    console.log(`  ${changedCount} server(s) do not start because their program changed since it was pinned.`);
    console.log(`  Look at each change above. If you expect it, run ${MCP_PIN('<client>/<server>')}.\n`);
  }
  if (otherEntryCount > 0) {
    console.log(
      `  ${otherEntryCount} server(s) start with secrets bound to another entry. Remove each one unless it should start with those secrets.\n`,
    );
  }
  if (placeRefused.home + placeRefused.project > 0) {
    console.log(
      `  ${placeRefused.home + placeRefused.project} bound server(s) do not start from this directory; each line above says why.`,
    );
    if (homeCopies > 0) console.log(HOME_COPY_FOOTER());
    if (placeRefused.project > 0) {
      console.log('  Remove each copy of a project binding named above; protect-mcp does not replace a project binding.');
    }
    console.log();
  }
  if (projectLevelCount > 0) {
    console.log(
      `  ${projectLevelCount} server(s) run through the wrapper from project-level configs protect-mcp does not rewrite, so they do not start: ${[...projectLevelFiles].map(listedName).join(', ')}.`,
    );
    console.log(
      `  protect-mcp binds entries only in home configs and in a project's .mcp.json; to run one of these servers, add it to one of those and run \`${cliCommand('protect-mcp')}\`.\n`,
    );
  }
  if (leftExposedCount > 0) {
    console.log(
      `  ${leftExposedCount} exposed server(s) are in project-level configs that protect-mcp does not rewrite: ${[...leftExposedFiles].join(', ')}.`,
    );
    console.log("  protect-mcp would write this machine's wrapper path into them, and these files are usually committed.");
    console.log(`  Move each value out of its file and rotate it, then run \`${cliCommand('mcp-status')}\` again.\n`);
  }
  if (uncheckedCount > 0) {
    printUncheckedFix(uncheckedCount, 'mcp-status');
  }
  if (unparsed.length > 0) {
    printUnparsedFix(unparsed.length, 'the servers in them were not checked', 'mcp-status');
  }
  return unsupported ? 1 : 0;
}

/**
 * The clauses for a project binding whose directory or bound config could not
 * be resolved (checkLaunchPlace's project-unresolved), chosen by the
 * verdict's own fields: the directory is absent; the directory is there and
 * the bound config in it is absent; either could not be read, with the code.
 */
const PROJECT_NOT_HERE = (project: string): string =>
  `its binding is to the project in ${listedName(project)}, which is not on this machine`;
const PROJECT_CONFIG_NOT_HERE = (project: string, file: string): string =>
  `its binding is to the project in ${listedName(project)}, and ${listedName(file)} is not on this machine`;
const PROJECT_UNREADABLE = (project: string, unread: string, code: string): string =>
  `its binding is to the project in ${listedName(project)}, and ${listedName(unread)} could not be read (${code})`;

/** Why checkLaunchPlace refused an entry, for its mcp-status line: paths only, never the id. */
function placeState(place: Exclude<McpPlaceVerdict, { refused: false }>): string {
  switch (place.refused) {
    case 'outside-project':
      return `its binding is to the project in ${listedName(place.project)}, and this directory is ${listedName(place.startDir)}`;
    case 'project-unresolved':
      if (place.code !== 'ENOENT' && place.code !== 'ENOTDIR') return PROJECT_UNREADABLE(place.project, place.path, place.code);
      return place.path === place.project
        ? PROJECT_NOT_HERE(place.project)
        : PROJECT_CONFIG_NOT_HERE(place.project, place.path);
    case 'start-unresolved':
      return `this directory could not be resolved (${place.code})`;
    case 'copy-found':
      return `its binding also appears in ${listedName(place.file)}`;
    case 'copy-unchecked':
      return `${listedName(place.file)} could not be checked for a copy of its binding (${place.why})`;
  }
}

/**
 * The line for a pair mcp-unprotect leaves because its binding names an entry
 * in a file this run did not restore: the stored names it left (`names`,
 * never a value), then that entry's location. It cites no command.
 */
const LEFT_BOUND_UNRESTORED = (label: string, names: string[], entry: string): string =>
  `  ? ${label}: left in the store: ${names.map(listedName).join(', ')}. They are bound to ${entry}, which this run did not restore.`;

/**
 * The line for a pair with no binding that mcp-unprotect leaves in a store
 * shared between machines: the stored names it left (`names`, never a
 * value), then that `backend` is read from other machines as well, so an
 * entry on one of them may read the pair. It cites no command.
 */
const LEFT_SHARED_UNBOUND = (label: string, names: string[], backend: string): string =>
  `  ? ${label}: left in the store: ${names.map(listedName).join(', ')}. No binding is stored for them, and the ${backend} backend is read from other machines as well, so an entry there may read them.`;

/**
 * The line for a pair mcp-unprotect leaves because protect-mcp in another
 * secretless home stored its binding (see ownsBinding): the stored names it
 * left (`names`, never a value), then that the pair was bound by protect-mcp
 * in another secretless home, on another machine or on this one before its
 * ~/.secretless-ai was replaced. It cites no command, never says the bound
 * entry no longer exists, and names no command that deletes a binding.
 */
export const LEFT_ANOTHER_MACHINE = (label: string, names: string[]): string =>
  `  ? ${label}: left in the store: ${names.map(listedName).join(', ')}. They were bound by protect-mcp on another machine, or on this one before ~/.secretless-ai was replaced.`;

/**
 * The line for a pair mcp-unprotect leaves because its binding, read again
 * just before the delete, is not the one this run read
 * (BindingWriteRefusedError): the stored names it left (`names`, never a
 * value), then that the binding changed after this run read it. It cites no
 * command.
 */
export const LEFT_CHANGED = (label: string, names: string[]): string =>
  `  ? ${label}: left in the store: ${names.map(listedName).join(', ')}. The binding stored for them changed after this run read it.`;

/**
 * After a file is restored, each pair its wrapped entries read is deleted
 * from the store, with its binding, only where an entry of that server's name
 * in the restored file holds every name stored under the pair at an equal
 * value, and the pair's binding is absent or names an entry in a file this
 * run restored (`restoredFiles`): the file then has them, and no entry
 * outside the restored files loses them. In a store shared between machines,
 * a pair with no binding is left: an entry on another machine may read it,
 * and so is a pair whose binding this secretless home did not store (see
 * ownsBinding; `homeId` is this home's id, read once, or undefined where it
 * holds none that can be read). Any other pair is left, and its line names
 * the stored names the file does not hold, or the stored names it left and
 * why: the entry its binding names, the shared store, the other home that
 * bound it, or that its binding changed after this run read it (names and
 * paths only).
 */
async function clearRestoredPairs(
  reads: Array<{ filePath: string; reads: WrapperRead }>,
  restoredFiles: readonly string[],
  homeId: string | undefined,
): Promise<void> {
  const restored = discoverMcpConfigsDetailed().configs;
  // A pair is looked at once per store.
  const done = new Map<McpVault, Set<string>>();
  for (const { filePath, reads: pair } of reads) {
    const pairs = done.get(pair.vault) ?? new Set<string>();
    done.set(pair.vault, pairs);
    const key = JSON.stringify([pair.client, pair.server]);
    if (pairs.has(key)) continue;
    pairs.add(key);
    const label = listedName(`${pair.client}/${pair.server}`);
    let stored: Record<string, string>;
    try {
      stored = await pair.vault.getServerSecrets(pair.client, pair.server);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`  ? ${label}: left in the store; it could not be read (${escapeForDisplay(msg)}).`);
      continue;
    }
    const names = Object.keys(stored).sort();
    if (names.length === 0) continue;
    const entries = restored
      .filter((config) => config.filePath === filePath)
      .flatMap((config) => config.servers)
      .filter((entry) => entry.name === pair.server);
    const notHeld =
      entries
        .map((entry) => names.filter((name) => entry.env[name] !== stored[name]))
        .sort((a, b) => a.length - b.length)[0] ?? names;
    if (notHeld.length > 0) {
      console.log(
        `  ? ${label}: left in the store: ${notHeld.map(listedName).join(', ')}. The restored file does not hold these values.`,
      );
      continue;
    }
    let found: McpBinding | undefined;
    try {
      found = await pair.vault.getBinding(pair.client, pair.server);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.log(`  ? ${label}: left in the store; it could not be read (${escapeForDisplay(msg)}).`);
      continue;
    }
    const binding = found;
    if (binding === undefined && !isPerMachineStore(pair.vault.backendName)) {
      console.log(LEFT_SHARED_UNBOUND(label, names, pair.vault.backendName));
      continue;
    }
    if (binding !== undefined && !restoredFiles.some((file) => sameFile(file, binding.file))) {
      console.log(LEFT_BOUND_UNRESTORED(label, names, boundEntryName(binding)));
      continue;
    }
    // A binding another secretless home stored is that home's, though the
    // file it names is at a path this run restored: on a store several
    // machines read, that path may be the same one on another machine.
    if (binding !== undefined && !ownsBinding(pair.vault.backendName, binding, homeId)) {
      console.log(LEFT_ANOTHER_MACHINE(label, names));
      continue;
    }
    // The binding is read again before the delete, which is made only where
    // it is still the one read above (see McpVault.removeOwnedPair).
    try {
      await pair.vault.removeOwnedPair(pair.client, pair.server, binding, homeId);
    } catch (err) {
      if (!(err instanceof BindingWriteRefusedError)) throw err;
      console.log(err.why === 'not-owned' ? LEFT_ANOTHER_MACHINE(label, names) : LEFT_CHANGED(label, names));
      continue;
    }
    console.log(
      `  - Deleted from the store: ${label} (${names.length} name(s); the restored file holds the same values)`,
    );
  }
}

export async function runMcpUnprotect(): Promise<number> {
  console.log('\n  Secretless MCP Unprotect\n');

  const home = os.homedir();
  const backupDir = path.join(home, '.secretless-ai', 'mcp-backups');

  // protect-mcp leaves a project-level config other than .mcp.json as it is,
  // so there is no backup of one to restore.
  const discovered = discoverMcpConfigsDetailed();
  const configs = discovered.configs.filter(rewrittenByProtectMcp);
  // A backup is of a whole file, so a file with several server maps (the top
  // level and each project of ~/.claude.json) is restored once, and a part of
  // it that could not be parsed is restored with the rest of it.
  const files = [...new Set(configs.map((config) => config.filePath))];
  const unparsed = discovered.unparsed.filter(
    (config) => rewrittenByProtectMcp(config) && !files.includes(config.filePath),
  );
  // The pairs each file's wrapped entries read, taken before the file is
  // restored: the restored file no longer names them.
  const vaults = new Map<string, McpVault>();
  let wrapped: Array<{ filePath: string; reads: WrapperRead | undefined }>;
  try {
    wrapped = configs.flatMap((config) =>
      config.servers
        .filter((entry) => entry.alreadyProtected)
        .map((entry) => ({ filePath: config.filePath, reads: wrapperRead(entry, vaults) })),
    );
  } catch (err) {
    // A wrapped entry reads the configured backend and the config names one
    // this version does not implement: its pair cannot be found or deleted,
    // so nothing is restored and nothing is deleted (#182).
    if (!(err instanceof UnsupportedBackendError)) throw err;
    console.error(formatCommandError(err));
    return 1;
  }
  const restoredFiles: string[] = [];
  const cleared: Array<{ filePath: string; reads: WrapperRead }> = [];

  for (const filePath of files) {
    if (restoreConfig(filePath, backupDir)) {
      console.log(`  + Restored: ${filePath}`);
      restoredFiles.push(filePath);
      for (const entry of wrapped) {
        if (entry.filePath === filePath && entry.reads) cleared.push({ filePath, reads: entry.reads });
      }
    }
  }
  // The secretless home's id is read once and never created here: a pair
  // whose binding another home stored is left (see clearRestoredPairs).
  await clearRestoredPairs(cleared, restoredFiles, bindingHomeId(path.join(home, '.secretless-ai')));
  // A restored server no longer runs through the wrapper, so its pin would
  // only meet a later protect-mcp as a program that changed.
  try {
    removePins(secretlessHome(home), (pin) => restoredFiles.some((file) => pinIsIn(pin, file)));
  } catch (err) {
    console.log(`  ? The pins of the restored servers were left: ${err instanceof PinsFileError ? err.message : escapeForDisplay(String(err))}`);
  }
  const restored = restoredFiles.length;

  // A config that could not be parsed was not looked at, so "no backups"
  // covers only the configs that were read.
  if (restored > 0) {
    console.log(`\n  Restored ${restored} config(s) to original state.\n`);
  } else if (unparsed.length === 0) {
    console.log('  No backups found to restore.\n');
  } else if (files.length > 0) {
    console.log('  No backups found to restore for the configs that were read.\n');
  }
  if (unparsed.length > 0) {
    printUnparsedConfigs(unparsed, 'not restored');
    printUnparsedFix(unparsed.length, 'no backup of them was restored', 'mcp-unprotect');
  }
  return 0;
}
