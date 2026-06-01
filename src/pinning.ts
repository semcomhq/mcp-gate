// Spawn-time supply-chain gate: refuse to launch an UNPINNED fetch-and-run
// command. `npx -y @scope/pkg` (no version) resolves to the LATEST package and
// its latest transitive tree on every run — exactly how a compromised release
// (the shai-hulud-class npm worm) auto-executes with the agent's authority. The
// gate runs before any child code, so this is runtime enforcement that a
// hand-edited config can't get around (vs the auditor's --harden, which only
// rewrites the file). Deny-by-default; opt out only with an explicit flag.

// Commands that FETCH a package and run it. A plain binary or `node ./x` is not
// here, so it passes untouched. pnpm/yarn only fetch via their `dlx` subcommand;
// pipx only via `run`.
const RUNNER_BASENAMES = new Set(["npx", "bunx", "uvx", "dlx"]);

function basename(cmd: string): string {
  const b = cmd.replace(/\\/g, "/").split("/").pop() ?? cmd;
  return b.replace(/\.(cmd|exe|ps1)$/i, "");
}

const EXACT_SEMVER = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)*$/;
// Value-bearing flags whose argument IS a package spec, across the family.
const SPEC_FLAGS = new Set(["-p", "--package", "--from", "--with"]);

export interface SpecVerdict {
  spec: string;
  pinned: boolean;
  why: string;
}

export interface PinningResult {
  isFetchRunner: boolean;
  runner?: string;
  specs: SpecVerdict[];
  unpinned: SpecVerdict[];
}

function isLocalPath(spec: string): boolean {
  return spec.startsWith("./") || spec.startsWith("../") || spec.startsWith("/") || spec.startsWith("file:") || spec === ".";
}

/** The version segment of a registry spec, or null if none (handles @scope/). */
function versionOf(spec: string): string | null {
  let rest = spec;
  if (rest.startsWith("@")) rest = rest.slice(1); // skip the scope '@'
  const at = rest.indexOf("@");
  return at < 0 ? null : rest.slice(at + 1);
}

function verdictFor(spec: string): SpecVerdict {
  if (isLocalPath(spec)) return { spec, pinned: true, why: "local path (your own code)" };
  const v = versionOf(spec);
  if (v === null) return { spec, pinned: false, why: "no version — resolves to latest on every run" };
  if (EXACT_SEMVER.test(v)) return { spec, pinned: true, why: `exact version ${v}` };
  return { spec, pinned: false, why: `'${v}' is a tag or range, not an exact version` };
}

/** Detect the fetch-and-run family, extract its package spec(s), and judge each. */
export function checkPinning(command: string, args: string[]): PinningResult {
  const cmd = basename(command);
  let runner: string | undefined;
  let specArgs: string[] = args;

  if (RUNNER_BASENAMES.has(cmd)) {
    runner = cmd;
  } else if ((cmd === "pnpm" || cmd === "yarn") && args[0] === "dlx") {
    runner = `${cmd} dlx`;
    specArgs = args.slice(1);
  } else if (cmd === "pipx" && args[0] === "run") {
    runner = "pipx run";
    specArgs = args.slice(1);
  } else {
    return { isFetchRunner: false, specs: [], unpinned: [] };
  }

  // Collect specs: any --package/-p/--from/--with VALUE, plus the FIRST bare
  // positional (the package to run). Args after it are the wrapped program's
  // args, not package specs.
  const specs: string[] = [];
  for (let i = 0; i < specArgs.length; i++) {
    const a = specArgs[i];
    if (SPEC_FLAGS.has(a) && specArgs[i + 1]) {
      specs.push(specArgs[++i]);
      continue;
    }
    if (a.startsWith("-")) continue; // a flag we don't care about
    specs.push(a); // first positional = the package to run
    break;
  }

  const verdicts = specs.map(verdictFor);
  return {
    isFetchRunner: true,
    runner,
    specs: verdicts,
    unpinned: verdicts.filter((v) => !v.pinned),
  };
}
