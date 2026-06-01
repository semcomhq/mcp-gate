// The bound a single server is gated to. Sourced EITHER from the auditor's
// `--policy` output (the closure: agent-auditor derives it) OR from direct flags.
import { readFileSync } from "node:fs";

export interface Bound {
  server: string;
  net: string[]; // allowed egress hosts ([] = none; ["*"] = inherently broad, can't gate)
  fs: string[]; // allowed filesystem roots ([] = none)
  secrets: string[]; // env keys the child may hold (values come from the gate's own env)
}

/** Shape of one entry in agent-auditor's `--policy` output (ServerBounding). */
interface PolicyEntry {
  server: string;
  net?: string[];
  fs?: string[];
  secrets?: string[];
}

/** Load a named server's bound from an agent-auditor `--policy` JSON file. */
export function boundFromPolicy(file: string, server: string): Bound {
  const doc = JSON.parse(readFileSync(file, "utf8"));
  const entries: PolicyEntry[] = doc?.servers ?? [];
  const e = entries.find((x) => x.server === server);
  if (!e) {
    const names = entries.map((x) => x.server).join(", ");
    throw new Error(`server '${server}' not found in policy ${file} (have: ${names})`);
  }
  return { server, net: e.net ?? [], fs: e.fs ?? [], secrets: e.secrets ?? [] };
}

/** Build a bound directly from flags (no policy file). */
export function boundFromFlags(net: string[], fs: string[], secrets: string[]): Bound {
  return { server: "(flags)", net, fs, secrets };
}
