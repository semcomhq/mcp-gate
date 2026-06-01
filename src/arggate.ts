// Control #4 — MCP-argument gating, the userland sleeper. The gate sees every
// tools/call BEFORE it reaches the child. For any argument that is a URL or a
// filesystem path, it applies the verified caps to the ARGUMENT and refuses the
// call if it is out of bounds. This fully bounds the AGENT-DRIVEN vector (a
// prompt-injected agent asking the server's tools to reach out of bounds) with
// no OS sandbox — it does nothing against a dep acting autonomously (that's #1/#3).
import { host_in_allowlist } from "./caps/host_in_allowlist";
import { path_within_root } from "./caps/path_within_root";
import type { Bound } from "./policy";

const URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const PATHY_VALUE_RE = /^(\/|~|\.\.?\/)/; // absolute, home, or explicitly-relative
const PATHY_KEY_RE = /(^|[_-])(path|file|filename|dir|directory|folder|location|cwd|src|source|dest|destination|output)([_-]|$)/i;

export interface GateDecision {
  allowed: boolean;
  reason?: string;
  notes: string[]; // non-fatal observations (e.g. ungated path arg)
}

function walk(value: unknown, key: string, visit: (key: string, val: string) => void): void {
  if (typeof value === "string") {
    visit(key, value);
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => walk(v, `${key}[${i}]`, visit));
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) walk(v, key ? `${key}.${k}` : k, visit);
  }
}

export function gateToolCall(params: any, bound: Bound): GateDecision {
  const offenders: string[] = [];
  const notes: string[] = [];
  const args = params?.arguments ?? {};

  walk(args, "", (key, val) => {
    if (URL_RE.test(val)) {
      // A URL argument — gate against the net allowlist.
      if (bound.net.includes("*")) {
        notes.push(`url ${key} not gated (server net bound is broad "*")`);
        return;
      }
      if (bound.net.length === 0) {
        offenders.push(`${key}=${val} (URL arg, but server has NO net bound)`);
        return;
      }
      if (!host_in_allowlist(val, bound.net)) offenders.push(`${key}=${val} (host not on net allowlist)`);
      return;
    }
    const looksLikePath = PATHY_VALUE_RE.test(val) || PATHY_KEY_RE.test(key);
    if (looksLikePath) {
      if (bound.fs.length === 0) {
        // No fs root to check against. Don't break the server on a false
        // positive; surface it instead. The real fs bound is the Tier-B sandbox.
        notes.push(`path-ish ${key}=${val} not gated (server has no fs bound)`);
        return;
      }
      const within = bound.fs.some((root) => path_within_root(val, root));
      if (!within) offenders.push(`${key}=${val} (path outside allowed root(s) [${bound.fs.join(", ")}])`);
    }
  });

  if (offenders.length) {
    return { allowed: false, reason: `out-of-bound tool argument(s): ${offenders.join("; ")}`, notes };
  }
  return { allowed: true, notes };
}
