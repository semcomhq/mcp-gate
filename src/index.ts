#!/usr/bin/env node
// @semcomhq/mcp-gate — a transparent MCP supervisor that bounds an unmodifiable
// server (and its whole dependency tree) using verified caps as the policy.
// Tier-A core: env firewall + egress allowlist proxy + MCP-argument gating + relay.
//
//   # config from the auditor's policy (the closure):
//   agent-auditor config.json --policy > policy.json
//   mcp-gate --policy policy.json --server github -- npx -y @modelcontextprotocol/server-github
//
//   # or direct flags:
//   mcp-gate --allow api.github.com --secret GITHUB_PERSONAL_ACCESS_TOKEN \
//            -- npx -y @modelcontextprotocol/server-github
import { boundFromPolicy, boundFromFlags, type Bound } from "./policy";
import { checkPinning } from "./pinning";
import { runGate } from "./gate";

function usage(msg?: string): never {
  if (msg) process.stderr.write(`mcp-gate: ${msg}\n`);
  process.stderr.write(
    "usage: mcp-gate (--policy <file> --server <name> | [--allow <host>]… [--root <dir>]… [--secret <KEY>]…) -- <command> [args…]\n" +
      "  Wraps <command> (an MCP server) and bounds it:\n" +
      "    --allow  <host>   egress allowlist entry (exact, or *.suffix). Repeatable.\n" +
      "    --root   <dir>    filesystem root for path-argument gating. Repeatable.\n" +
      "    --secret <KEY>    env key the child may hold (value taken from THIS process's env). Repeatable.\n" +
      "    --policy <file>   read the bound from an agent-auditor `--policy` JSON…\n" +
      "    --server <name>   …for this server name.\n" +
      "    --allow-unpinned  permit an unpinned fetch-and-run command (npx/dlx/uvx…); off by default.\n",
  );
  process.exit(2);
}

const argv = process.argv.slice(2);
const sep = argv.indexOf("--");
if (sep < 0) usage("missing `--` before the wrapped command");
const opts = argv.slice(0, sep);
const childCmd = argv.slice(sep + 1);
if (childCmd.length === 0) usage("no command after `--`");

function collect(flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < opts.length; i++) if (opts[i] === flag && opts[i + 1]) out.push(opts[++i]);
  return out;
}
function single(flag: string): string | undefined {
  const i = opts.indexOf(flag);
  return i >= 0 ? opts[i + 1] : undefined;
}

let bound: Bound;
const policyFile = single("--policy");
if (policyFile) {
  const server = single("--server");
  if (!server) usage("--policy requires --server <name>");
  bound = boundFromPolicy(policyFile, server!);
} else {
  const net = collect("--allow");
  const fs = collect("--root");
  const secrets = collect("--secret");
  if (net.length === 0 && fs.length === 0 && secrets.length === 0) {
    usage("provide a bound: --policy/--server, or at least one of --allow/--root/--secret");
  }
  bound = boundFromFlags(net, fs, secrets);
}

// Spawn-time supply-chain gate: refuse an unpinned fetch-and-run command.
const pin = checkPinning(childCmd[0], childCmd.slice(1));
if (pin.isFetchRunner) {
  const allowUnpinned = opts.includes("--allow-unpinned");
  for (const s of pin.specs) {
    process.stderr.write(`[mcp-gate] pin: ${s.pinned ? "OK  " : "BAD "} ${s.spec}  (${s.why})\n`);
  }
  if (pin.unpinned.length && !allowUnpinned) {
    process.stderr.write(
      `[mcp-gate] REFUSING to launch: '${pin.runner}' with unpinned package(s) [${pin.unpinned
        .map((s) => s.spec)
        .join(", ")}].\n` +
        `[mcp-gate] Unpinned fetch-and-run resolves to the LATEST package + transitive tree on every run —\n` +
        `[mcp-gate] the supply-chain / worm vector. Pin an exact version (pkg@1.2.3) or vendor it locally.\n` +
        `[mcp-gate] To override anyway (not recommended): add --allow-unpinned.\n`,
    );
    process.exit(3);
  }
  if (pin.unpinned.length && allowUnpinned) {
    process.stderr.write(
      `[mcp-gate] WARNING: --allow-unpinned set — launching '${pin.runner}' with unpinned package(s). ` +
        `A compromised release will auto-run with the gate's granted authority.\n`,
    );
  }
}

runGate(bound, childCmd[0], childCmd.slice(1)).catch((e) => {
  process.stderr.write(`[mcp-gate] fatal: ${e?.message ?? e}\n`);
  process.exit(1);
});
