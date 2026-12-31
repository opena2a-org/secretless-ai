/**
 * argv normalisation — one derivation, applied once at the entry point.
 *
 * WHY THIS FILE EXISTS. Every command used to parse its own argv, and each
 * parser recognised exactly the spellings its author happened to think of.
 * `--only=NAME` was not one of them, so `run` dropped the selector and injected
 * the ENTIRE credential store into the child process. `--dryrun` was not one of
 * them, so `clean` performed the irreversible in-place redaction it had been
 * asked to preview. `--path=DIR` was not one of them, so `clean` walked every
 * transcript on the machine instead of the one directory named — measured at
 * 9,119 files against the 1 the user asked for.
 *
 * Those are not three bugs. They are one: a token the user typed is discarded,
 * and the command proceeds with a scope WIDER than the one requested, exits 0,
 * and says nothing. `--only` and `--path` are both scope NARROWING flags, which
 * is what makes dropping them dangerous rather than merely annoying.
 *
 * THE RULE. A flag that is present, in any spelling, never widens scope. It
 * binds, or the command refuses to run.
 *
 * WHY IT IS NOT AN `=` BRANCH PER COMMAND. That was the obvious fix and it is
 * the wrong one: it adds a parsing surface to every command, and a parsing
 * surface per command is precisely what produced this class. Normalisation
 * happens once, here, before dispatch. Every existing downstream consumer —
 * `args.includes('--dry-run')`, `args.indexOf('--path')` — keeps working
 * unchanged, because by the time it runs it is looking at the split form.
 *
 * SAFETY PROPERTY OF AN INCOMPLETE REGISTRY. Splitting only ever happens for a
 * flag this file records as taking a value. An unregistered `--foo=bar` is left
 * whole and falls through to the unknown-flag path exactly as it does today, so
 * a gap in the table degrades to the OLD behaviour and can never invent a
 * positional argument the user did not type. The direction of that failure is
 * deliberate.
 */

/**
 * IMPORTS ARE LOAD-BEARING HERE. `mcp-wrapper.ts` imports this module, and
 * `protect-mcp` installs the wrapper by copying `dist/` — and ONLY `dist/` — to
 * `~/.secretless-ai/bin`. Anything this module reaches that lives outside
 * `dist/` is therefore missing in the installed layout. An earlier draft
 * imported `commands/utils` for its `CLI_BARE` constant, which does
 * `require('../../package.json')`; in the copied tree that path does not exist,
 * so every protected MCP server died at startup with MODULE_NOT_FOUND. Caught
 * by `mcp/e2e.test.ts`, which spawns the wrapper from a real installed copy.
 *
 * Keep this module's dependencies to leaf modules with no package-relative
 * requires. Presentation that needs `CLI_BARE` lives in `cli.ts` instead.
 */
import { nearestMatch } from './near-miss';

/**
 * Exit code for a usage error, matching what the CLI already uses for one:
 * `scan` refusing multiple paths and `rejectUnknownFlagAsDirArg` both return 2.
 * Reserved from the scanner's own 0/1, where 1 means "credentials found".
 */
export const EXIT_USAGE = 2;

/** How a verb treats a flag it does not recognise. */
export type UnknownFlagPolicy =
  /** Refuse to run, exit EXIT_USAGE, before any side effect. */
  | 'reject'
  /** Print a warning and continue. */
  | 'warn';

export interface VerbSpec {
  /** Flag spelling -> whether it consumes the FOLLOWING argv token as its value. */
  flags: Record<string, boolean>;
  /**
   * What to do with a flag not in `flags`.
   *
   * THE AXIS IS WHETHER THE VERB EMITS A VERDICT, not whether it can write.
   * The write-based axis was inherited from the harm model of a file-mutation
   * tool, and it is wrong for a scanner: the cost of a dropped flag here is not
   * a wasted run, it is a wrong answer the user acts on.
   *
   * Measured — the same dropped flag, two trees, and the exit code that made
   * this look safe came from somewhere else entirely:
   *
   *   scan <tree WITH a credential>   --nosuchflag  -> exit 1, "1 credential found"
   *   scan <tree WITHOUT a credential> --nosuchflag -> exit 0, "No hardcoded credentials found."
   *
   * The 1 was the finding. On a clean tree, warn-and-continue emits the
   * strongest clean claim the tool can make over a scan whose scope the user
   * asked to change and did not get. `scan-staged --no-ignoree` is the same
   * shape on the PRE-COMMIT GATE: exit 0, empty stdout, a warning on the one
   * stream a git hook reliably swallows.
   *
   * So `reject` on the verdict-emitting verbs, and `warn` only where a refusal
   * would be worse than a wrong answer — `feedback` and `diff`, which report no
   * verdict, and the `secretless-mcp` wrapper, whose argv lines live in
   * hand-edited client configs where a refusal is a server that will not start.
   * That failure is loud, and loud is not the class this guards against.
   */
  unknownFlags: UnknownFlagPolicy;
  /**
   * True when everything from the first bare `--` is a child command. That tail
   * is the CHILD's argv, not ours: rewriting `--only=x` inside it would corrupt
   * the command the user is wrapping.
   */
  passthrough?: boolean;
  /**
   * True when this verb actually implements `--json`.
   *
   * It is now the single source of truth for that, in both directions: the verb
   * declares `--json` in its own `flags` AND sets this, and `jsonVerbs()` reads
   * it to name the honoring verbs in the refusal every other verb produces. A
   * test pins it against the `--json` read sites in `cli.ts`, so a verb that
   * starts or stops implementing JSON cannot leave this behind.
   *
   * Before 0.23.0 this governed only whether a refusal message NAMED `--json`
   * as supported, because acceptance was global. That half-measure is gone: the
   * flag is either implemented or not a flag.
   */
  honorsJson?: boolean;
  /**
   * Value flags that may be given more than once, each occurrence adding a
   * value rather than replacing one. Every other value flag refuses a repeat
   * (#120). Only for a flag whose reader collects every occurrence: listing a
   * flag here that is read once reopens the silent-drop #120 closed.
   */
  repeatable?: readonly string[];
}

/**
 * Accepted by every verb.
 *
 * `--json` USED TO BE HERE, and that is what 0.23.0 changes. It is now declared
 * by the two verbs that implement it, so on every other verb it is simply not a
 * flag — which is the honest description of what it was all along.
 *
 * The rule since 0.23.0: a flag the tool accepts is a flag the
 * tool honors. `--json` on a verb that does not implement it exits 2 naming the
 * verbs that do, rather than warning, because a machine consumer reading exit 0
 * plus human text is the same false-clean class the rest of this file closes.
 *
 * Measured on 0.22.1 across all 32 verbs: 2 honor it, and of the other 30, 15
 * truly ignored it, 11 mistook it for a SUBCOMMAND (`cache` and `backend`
 * silently falling through to a normal-looking status page at exit 0), and 4
 * mistook it for a POSITIONAL. The last group is why this is not cosmetic:
 * `verify --json` resolved `--json` as the project directory, so the AI-context
 * scan ran against a path that does not exist and printed `AI context: clean
 * (no credentials found)` for a directory whose `CLAUDE.md` held a live
 * Anthropic key. That is not accept-and-ignore; it is answering a different
 * question and reporting it as clean.
 */
const GLOBAL_FLAGS: Readonly<Record<string, boolean>> = {
  '--help': false,
  '-h': false,
};

/**
 * Every verb the dispatcher accepts, with the flags it actually reads.
 *
 * `unknownFlags` is `reject` by default and `warn` only by exception. The
 * exceptions are listed with their reason, because an unexplained `warn` is how
 * a verdict-emitting verb quietly rejoins the warn-and-continue class.
 *
 * It used to be keyed on whether the verb can WRITE. That axis came from the
 * harm model of a file-mutation tool and was wrong here — see `UnknownFlagPolicy`
 * for the measurement that retired it. Writing verbs still reject, but they
 * reject because a dropped flag is a wrong action, not because writing is the
 * test. `clean` and `clean-history` remain the sharpest of those: destructive by
 * default, with `--dry-run` the only thing that makes either a preview.
 *
 * A verb whose flag list is incomplete would reject a working command, so
 * `argv.test.ts` derives the flag literals from the source and asserts this
 * table covers them. The test reads the source, not this table, so the two
 * cannot agree by construction. A second test pins the POLICY per verb, in both
 * directions, so neither flipping the table wholesale nor demoting one verb can
 * pass quietly.
 */
export const VERBS: Readonly<Record<string, VerbSpec>> = {
  // --- verbs whose output IS the answer: a dropped flag is a wrong verdict ---
  scan: {
    flags: {
      '--history': false,
      '--include-tests': false,
      '--include-config': false,
      '--explain': false,
      '--no-ignore': false,
      '--show-placeholders': false,
      '--check-validity': false,
      '--min-confidence': true,
      '--max-files': true,
      '--max-file-size': true,
      '--json': false,
      '--format': true,
    },
    unknownFlags: 'reject',
    honorsJson: true,
  },
  // `status` already refuses an unknown flag today, via
  // `rejectUnknownFlagAsDirArg` — the flag falls through as its directory
  // argument. Keeping it at `reject` preserves that exit code while replacing a
  // message that called the flag a bad path with one that calls it a bad flag.
  status: { flags: { '--json': false }, unknownFlags: 'reject', honorsJson: true },
  // `verify` is the one read-only verb where a swallowed flag changes the
  // ANSWER rather than wasting the run: `verify --alll` silently returns the
  // short report, and the user reads "36 known env vars not set (use --all to
  // list)" believing they ran the full listing.
  verify: { flags: { '--all': false }, unknownFlags: 'reject' },
  // The pre-commit gate, and the reason the whole axis changed. Measured with a
  // CLEAN staged set: `scan-staged --no-ignoree` exited 0 with EMPTY stdout and
  // the warning on stderr — the one stream a git hook reliably swallows. It has
  // no `--json` channel, so an exit code is the only signal that path has.
  // (Our own installed hook body passes no flags — `git-hook.ts:19` — so this
  // cannot refuse an existing installation under version skew.)
  'scan-staged': { flags: { '--no-ignore': false, '--allow-skipped': false }, unknownFlags: 'reject' },
  'scan-history': { flags: {}, unknownFlags: 'reject' },
  // EXCEPTION, and a deliberately temporary one. By the verdict test this
  // belongs on `reject`, but its sibling defect (clean-over-unparsed) is
  // assigned to the next release and reclassifying it here would widen this one.
  // It is swept with that fix, and the unit names it so it is not lost.
  'mcp-status': { flags: { '--history': false }, unknownFlags: 'warn' },
  inventory: { flags: { '--json': false }, unknownFlags: 'reject', honorsJson: true },
  // EXCEPTION: reports no verdict. A typo costs a wasted run, nothing more.
  feedback: { flags: {}, unknownFlags: 'warn' },
  // No flags of its own: `diff` reads one positional ref (commands/diff.ts:292).
  // The `--no-color`, `--verify` and `--show-toplevel` literals in that file are
  // arguments it passes to `git`, not flags it accepts — the distinction matters
  // because listing them here would make the tool silently accept three flags it
  // does not implement.
  diff: { flags: {}, unknownFlags: 'warn' },

  // --- writing verbs: a swallowed flag is a changed file --------------------
  clean: {
    flags: { '--dry-run': false, '--last': false, '--path': true },
    unknownFlags: 'reject',
  },
  'clean-history': {
    flags: { '--dry-run': false },
    unknownFlags: 'reject',
  },
  run: {
    flags: { '--only': true, '--allow-argv': false, '--profile': true },
    unknownFlags: 'reject',
    passthrough: true,
  },
  env: {
    flags: { '--only': true, '--profile': true },
    unknownFlags: 'reject',
  },
  // `--no-watch`: leave the transcript watcher as it is, and do not ask (#237).
  init: { flags: { '--no-watch': false }, unknownFlags: 'reject' },
  doctor: { flags: { '--fix': false }, unknownFlags: 'reject' },
  import: { flags: { '--detect': false, '--force': false }, unknownFlags: 'reject' },
  export: { flags: { '--out': true, '--only': true }, unknownFlags: 'reject' },
  setup: { flags: { '--check': false, '--backend': true }, unknownFlags: 'reject' },
  // `--meta` is read once per occurrence by `secret set` (commands/secrets.ts),
  // so it is the one repeatable flag. Each subcommand refuses the flags that
  // belong to another one; see SECRET_SUBCOMMAND_FLAGS there.
  // `--force` is read by `get` and `sync`; `--from`, `--only` and `--manifest`
  // by `sync` only, `--to`, `--vault` and `--as` by `push` only, and
  // `--dry-run` by both. Each subcommand refuses the others' flags.
  // `--where` and `--at` are read by `exposed`, `--needs-rotation` by `list`.
  secret: {
    flags: {
      '--force': false,
      '--description': true,
      '--meta': true,
      '--from-clipboard': false,
      '--keep-clipboard': false,
      '--no-shell-hook': false,
      '--long': false,
      '--app': true,
      '--needs-rotation': false,
      '--all-profiles': false,
      '--where': true,
      '--at': true,
      '--json': false,
      '--from': true,
      '--only': true,
      '--manifest': true,
      '--dry-run': false,
      '--to': true,
      '--vault': true,
      '--as': true,
      '--profile': true,
    },
    unknownFlags: 'reject',
    honorsJson: true,
    repeatable: ['--meta'],
  },
  // Trust the repository's `.secretless`, so its `profile:` line is followed (#181).
  trust: { flags: {}, unknownFlags: 'reject' },
  // `--dir` is read once per occurrence by `watch start` and `watch install`
  // (commands/transcript.ts), each adding a directory to watch (#237).
  watch: { flags: { '--dir': true }, unknownFlags: 'reject', repeatable: ['--dir'] },
  hook: { flags: { '--check-only': false, '--check-prompt': false }, unknownFlags: 'reject' },
  // `install` and `uninstall` write the global git config. `get`, `store` and
  // `erase` are run by git with the flags `install` wrote, so a refusal there
  // reaches the user as git's own prompt, never as a wrong credential.
  'git-credential': {
    flags: { '--host': true, '--name': true, '--username': true },
    unknownFlags: 'reject',
  },
  warm: { flags: { '--ttl': true, '--no-broker': false }, unknownFlags: 'reject' },
  install: { flags: {}, unknownFlags: 'reject' },
  'protect-mcp': { flags: { '--backend': true }, unknownFlags: 'reject' },
  'mcp-unprotect': { flags: {}, unknownFlags: 'reject' },
  'mcp-pin': { flags: { '--all': false }, unknownFlags: 'reject' },
  ignore: { flags: { '--pattern': true }, unknownFlags: 'reject' },
  telemetry: { flags: {}, unknownFlags: 'reject' },
  rules: { flags: { '--env': false, '--file': false, '--bash': false }, unknownFlags: 'reject' },
  backend: {
    flags: { '--yes': false, '--prefix': true, '--from': true, '--to': true },
    unknownFlags: 'reject',
  },
  migrate: { flags: { '--from': true, '--to': true }, unknownFlags: 'reject' },
  cache: { flags: {}, unknownFlags: 'reject' },
  scope: { flags: {}, unknownFlags: 'reject' },
  broker: {
    flags: {
      '--aim-url': true,
      '--aim-token': true,
      '--port': true,
      '--grant-file': true,
      '--agent-atx': true,
      '--policy-file': true,
      '--no-resolve': false,
      '--replay-refusal': false,
      // `broker check` (broker/check.ts).
      '--grant': true,
      '--path': true,
      // `broker connect` (broker/connect.ts), which also takes `--grant` and `--grant-file`.
      '--token-endpoint': true,
      '--client-id': true,
      '--trust-class': true,
      '--min-trust-level': true,
      '--oasb-level': true,
      '--scope': true,
      '--audience': true,
      '--ttl': true,
      // `broker issuer export` (commands/broker-issuer.ts).
      '--out': true,
      '--no-previous': false,
    },
    unknownFlags: 'reject',
  },
  vault: {
    // The union of every subcommand's flags rather than a per-subcommand table:
    // accepting `--limit` on `vault add` is what the tool does today and is not
    // what this release is about, while a per-subcommand table would be a
    // second parsing surface — the thing this file exists to avoid.
    flags: {
      '--name': true,
      '--value': true,
      '--env': true,
      '--description': true,
      '--operations': true,
      '--url-patterns': true,
      '--limit': true,
      '--since': true,
      '--namespace': true,
      '--env-name': true,
      '--env-file': true,
      '--dry-run': false,
    },
    unknownFlags: 'reject',
    passthrough: true,
  },
};

/**
 * `secretless-mcp`, the second published bin (package.json `bin`).
 *
 * It is not a verb of `secretless-ai` and has never been swept, which is the
 * whole reason it is here: the broker fail-open survived two dedicated sweeps
 * because both swept per COMMAND SURFACE, and this wrapper is a command surface
 * nobody was looking at. It carries the identical
 * `argv[i] === '--server' && argv[i + 1]` idiom, so `--vault-dir=/path` is
 * dropped and the wrapper silently reads the DEFAULT vault instead of the one
 * named — the same substitution as `clean --path=`, one bin over.
 *
 * `unknownFlags: 'warn'` rather than 'reject': these argv lines are written
 * into MCP client configs by `protect-mcp` and are edited by hand afterwards,
 * so refusing an unrecognised token would break a user's MCP server at startup
 * for a flag that may simply be new. Binding the ones we do know is the fix;
 * refusing the ones we do not is a separate decision with a different blast
 * radius.
 */
export const MCP_WRAPPER: VerbSpec = {
  flags: {
    '--server': true,
    '--client': true,
    '--vault-dir': true,
    '--vault-key': true,
    '--backend': true,
    // The id of the binding protect-mcp stored for the entry (see McpBinding).
    '--binding': true,
  },
  unknownFlags: 'warn',
  passthrough: true,
};

/** A secretless-mcp wrapper's args, read as the wrapper reads them (see readWrapperArgv). */
export interface WrapperArgv {
  /**
   * Each value flag of MCP_WRAPPER given before the `--` that ends the
   * wrapper's own args, with every value given for it, in order. The wrapper
   * reads the last one.
   */
  values: Map<string, string[]>;
  /** The command after that `--`, and its arguments, or undefined when no command follows one. */
  child?: { command: string; args: string[] };
}

/**
 * Read a secretless-mcp wrapper's args as the wrapper reads them: normalised
 * by prepareBinArgv, then each value flag of MCP_WRAPPER takes the token after
 * it as its value, the first `--` no flag took ends the wrapper's own args,
 * and the token after it is the command the wrapper starts. The wrapper,
 * protect-mcp and mcp-status read a config entry's args with this function,
 * so they read the same pair, binding and command from it.
 */
export function readWrapperArgv(argv: readonly string[]): WrapperArgv {
  const args = prepareBinArgv(MCP_WRAPPER, [...argv]).args;
  const values = new Map<string, string[]>();
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--') {
      return i + 1 < args.length ? { values, child: { command: args[i + 1], args: args.slice(i + 2) } } : { values };
    }
    if (MCP_WRAPPER.flags[args[i]] === true && args[i + 1] !== undefined) {
      const flag = args[i];
      const value = args[++i];
      const given = values.get(flag);
      if (given) given.push(value);
      else values.set(flag, [value]);
    }
  }
  return { values };
}

/**
 * The value readWrapperArgv reads for a flag of MCP_WRAPPER: the last one
 * given, or undefined when the args give none.
 */
export function wrapperFlag(argv: WrapperArgv, flag: string): string | undefined {
  const given = argv.values.get(flag);
  return given === undefined ? undefined : given[given.length - 1];
}

/**
 * A wrapper's args with `--binding <id>`: the value the wrapper reads for
 * --binding replaced where it stands, or, where the args give none, the flag
 * and id inserted immediately before the `--` that ends the wrapper's own
 * args. Every other token keeps its place and its bytes. Undefined when no
 * command follows a `--` in the args, or when the result would not read back
 * (readWrapperArgv) as the same flags and command with this id.
 */
export function withWrapperBinding(argv: readonly string[], id: string): string[] | undefined {
  const before = readWrapperArgv(argv);
  if (before.child === undefined) return undefined;

  // The raw tokens, walked as readWrapperArgv walks the normalised ones: a
  // `--flag=value` before the first `--` is one token here and two there.
  const firstDashes = argv.indexOf('--');
  let separator = -1;
  let bindingAt = -1;
  let bindingJoined = false;
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') {
      separator = i;
      break;
    }
    const eq = token.indexOf('=');
    const inHead = firstDashes === -1 || i < firstDashes;
    if (inHead && token.startsWith('--') && eq !== -1 && MCP_WRAPPER.flags[token.slice(0, eq)] === true) {
      if (token.slice(0, eq) === '--binding') {
        bindingAt = i;
        bindingJoined = true;
      }
      continue;
    }
    if (MCP_WRAPPER.flags[token] === true && argv[i + 1] !== undefined) {
      if (token === '--binding') {
        bindingAt = i;
        bindingJoined = false;
      }
      i++;
    }
  }
  if (separator === -1) return undefined;

  const next = [...argv];
  if (bindingAt === -1) next.splice(separator, 0, '--binding', id);
  else if (bindingJoined) next[bindingAt] = `--binding=${id}`;
  else next[bindingAt + 1] = id;

  const after = readWrapperArgv(next);
  const others = (read: WrapperArgv) =>
    JSON.stringify([...read.values].filter(([flag]) => flag !== '--binding').sort(([a], [b]) => a.localeCompare(b)));
  if (wrapperFlag(after, '--binding') !== id) return undefined;
  if (JSON.stringify(after.child) !== JSON.stringify(before.child) || others(after) !== others(before)) return undefined;
  return next;
}

export interface PreparedArgv {
  /** argv with every registered `--flag=value` split into two tokens. */
  args: string[];
  /**
   * Non-flag tokens after the verb, with flag VALUES excluded — so a path is
   * never mistaken for a value and a value is never mistaken for a path.
   */
  positionals: string[];
  /**
   * The value each value-taking flag was bound to: the token after it, or the
   * text after its `=`. The first one where the flag was given more than once.
   *
   * A token taken as a flag's value is in here as that value and not as a
   * flag of its own. Looking a flag up in `args` by spelling finds such a
   * token as well: in `scan --min-confidence --format`, `--format` is the value
   * of `--min-confidence`, and the token after it, read as `--format`'s value,
   * does not exist (#469).
   */
  values: ReadonlyMap<string, string>;
  /** Print to stderr; the command still runs. */
  warnings: string[];
  /** Print to stderr and exit EXIT_USAGE; the command must NOT run. */
  errors: string[];
}

/**
 * The flags a form of a verb takes, where that form takes fewer than the verb,
 * each keyed by the flag and mapped to the way a refusal of that form names it
 * (`--format json` where the form takes that one value).
 */
export type FormFlags = Readonly<Record<string, string>>;

/** `--path <value>` for a value-taking flag, `--dry-run` otherwise. */
function usageOf(flag: string, takesValue: boolean): string {
  return takesValue ? `${flag} <value>` : flag;
}

/** Every flag a verb accepts, in a stable order, for an error message. */
export function supportedFlags(spec: VerbSpec): string[] {
  const all = { ...GLOBAL_FLAGS, ...spec.flags };
  return Object.keys(all)
    .filter((f) => f !== '-h')
    .sort()
    .map((f) => usageOf(f, all[f]));
}

/**
 * The verbs that implement `--json`, derived from the registry rather than
 * written out, so the refusal message cannot name a verb that stopped
 * implementing it — or omit one that started.
 *
 * Computed on call, not at module load: `VERBS` is initialised below this
 * point and a module-level constant here would read it in its temporal dead
 * zone.
 */
export function jsonVerbs(): string[] {
  return Object.keys(VERBS).filter((v) => VERBS[v].honorsJson === true).sort();
}

/**
 * Normalise and validate one command line.
 *
 * `args` is the FULL argv after the node binary and script — `args[0]` is the
 * verb — so the caller can keep passing the same array it always did.
 *
 * `formFlags`, where given, is called with the normalised argv (the `args`
 * returned) when a flag is unknown. When it returns the flags of a form of the
 * verb, the did-you-mean for that flag is chosen from those flags and named as
 * the returned table names it, in place of the verb's own flags. Under
 * `scan --history` it was chosen from every `scan` flag, so `--explian` was
 * answered with `did you mean --explain?`, a flag `--history` refuses (#468).
 */
export function prepareArgv(
  verb: string | undefined,
  args: string[],
  formFlags?: (args: readonly string[]) => FormFlags | undefined,
): PreparedArgv {
  const spec = verb ? VERBS[verb] : undefined;
  // An unrecognised verb is the dispatcher's error to report, with its own help
  // output. Rewriting argv for a command that will not run helps nobody.
  if (!verb || !spec) return { args, positionals: [], values: new Map(), warnings: [], errors: [] };
  // args[0] is the verb; flags start at 1.
  return prepareWithSpec(spec, args, 1, true, formFlags);
}

/**
 * The same normalisation for a bin whose argv has no leading verb — the
 * `secretless-mcp` wrapper, whose first token is already a flag.
 */
export function prepareBinArgv(spec: VerbSpec, args: string[]): PreparedArgv {
  // `isVerb: false`. The `--json` refusal is a statement about THIS CLI's verb
  // contract; `secretless-mcp` has no such contract, its argv lines are written
  // into MCP client configs and hand-edited afterwards, and its `warn` policy
  // is a deliberate decision with a different blast radius. An unrecognised
  // `--json` there takes the ordinary unknown-flag path.
  return prepareWithSpec(spec, args, 0, false);
}

function prepareWithSpec(
  spec: VerbSpec,
  args: string[],
  firstFlagIndex: number,
  isVerb: boolean,
  formFlags?: (args: readonly string[]) => FormFlags | undefined,
): PreparedArgv {
  // Split at the first bare `--` BEFORE touching anything, so the child's argv
  // is preserved byte for byte.
  const sepIdx = spec.passthrough ? args.indexOf('--') : -1;
  const head = sepIdx === -1 ? args : args.slice(0, sepIdx);
  const tail = sepIdx === -1 ? [] : args.slice(sepIdx);

  const known: Record<string, boolean> = { ...GLOBAL_FLAGS, ...spec.flags };
  const knownNames = Object.keys(known);

  const out: string[] = [];
  const positionals: string[] = [];
  const warnings: string[] = [];
  const errors: string[] = [];
  const unknown: string[] = [];
  // Value flags already given, with the value each carried. Every verb reads
  // one value per flag, so a second one was dropped without a word:
  // `scan --max-files 10 --max-files 20000` scanned ten files (#120).
  const given = new Map<string, string>();
  const values = new Map<string, string>();
  const takeValue = (name: string, value: string): void => {
    if (!values.has(name)) values.set(name, value);
    if (spec.repeatable?.includes(name)) return;
    const previous = given.get(name);
    if (previous !== undefined) {
      errors.push(
        `${name} was given more than once ("${previous}" and "${value}"); ` +
        'only one value can apply, so give it once.',
      );
      return;
    }
    given.set(name, value);
  };

  for (let i = 0; i < head.length; i++) {
    const token = head[i];

    // The verb itself, where there is one.
    if (i < firstFlagIndex) { out.push(token); continue; }

    if (!token.startsWith('--')) {
      out.push(token);
      positionals.push(token);
      continue;
    }

    const eq = token.indexOf('=');
    const name = eq === -1 ? token : token.slice(0, eq);
    const inline = eq === -1 ? undefined : token.slice(eq + 1);
    const takesValue = known[name];

    if (takesValue === undefined) {
      // `--json` is refused rather than warned about, on EVERY verb that does
      // not implement it, whatever that verb's unknown-flag policy says.
      //
      // This deliberately overrides `unknownFlags: 'warn'`. Routing `--json`
      // through the ordinary unknown-flag path would refuse it on the twelve
      // verbs that reject and merely WARN on the six read-only ones — and a
      // warning on stderr beside exit 0 and human text on stdout is precisely
      // the false-clean shape a machine consumer cannot see. `--json` is the
      // one flag whose entire audience is a machine, so it is the one flag
      // where warn-and-continue is not available as an answer.
      if (isVerb && name === '--json') {
        const honoring = jsonVerbs().map((v) => `\`${v}\``);
        const list = honoring.length > 1
          ? `${honoring.slice(0, -1).join(', ')} and ${honoring[honoring.length - 1]}`
          : honoring.join('');
        errors.push(
          `--json is not implemented by this command, so it would have printed human text ` +
          `and exited as though it had answered. Only ${list} produce JSON.`,
        );
        out.push(name);
        continue;
      }
      // Left WHOLE on purpose. Splitting an unregistered `--foo=bar` would push
      // `bar` into the positional list, and for `scan` or `clean` a stray
      // positional is a path — a token the user never typed becoming a target.
      unknown.push(token);
      out.push(token);
      continue;
    }

    if (takesValue) {
      if (inline !== undefined) {
        // `--only=` (empty) is the flag WITH an empty value, not the flag
        // absent. That distinction is load-bearing: `--only ''` fails closed
        // downstream while a missing `--only` injects everything (#110).
        takeValue(name, inline);
        out.push(name, inline);
        continue;
      }
      if (i + 1 >= head.length) {
        errors.push(`${name} needs a value, but none was given.`);
        out.push(token);
        continue;
      }
      takeValue(name, head[i + 1]);
      out.push(name, head[i + 1]);
      // Consumed, so the value can never be re-read as a flag or a positional.
      i++;
      continue;
    }

    if (inline !== undefined) {
      errors.push(`${name} does not take a value, but was given "${inline}".`);
      out.push(name);
      continue;
    }
    out.push(token);
  }

  const prepared = out.concat(tail);
  if (unknown.length > 0) {
    // Read from the whole normalised argv, so the form is the same whether its
    // flag was typed before or after the unknown one.
    const form = formFlags?.(prepared);
    const lines = unknown.map((u) => {
      const near = nearestMatch(u, form ? Object.keys(form) : knownNames);
      if (!near) return u;
      return `${u} (did you mean ${form ? form[near] : usageOf(near, known[near])}?)`;
    });
    const plural = unknown.length > 1 ? 's' : '';
    if (spec.unknownFlags === 'reject') {
      errors.push(`Unknown option${plural}: ${lines.join(', ')}`);
    } else {
      warnings.push(`Warning: ignoring unknown flag${plural} ${lines.join(', ')}.`);
    }
  }

  return { args: prepared, positionals, values, warnings, errors };
}

