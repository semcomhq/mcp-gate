// The supervisor: spawn the wrapped server with a firewalled env routed through
// the egress proxy, then relay MCP JSON-RPC between the agent and the child —
// intercepting tools/call to apply argument gating. A denied call is answered to
// the agent directly with an error and is NEVER forwarded to the child.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { buildChildEnv } from "./envfirewall";
import { startEgressProxy } from "./proxy";
import { gateToolCall } from "./arggate";
import type { Bound } from "./policy";

const PREFIX = "[mcp-gate]";
const log = (line: string) => process.stderr.write(`${PREFIX} ${line}\n`);

interface Msg {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: any;
}

export async function runGate(bound: Bound, cmd: string, cmdArgs: string[]): Promise<void> {
  const proxy = await startEgressProxy(bound.net, log);
  const { env, passedSecrets, missingSecrets, strippedSecretShaped } = buildChildEnv(
    process.env,
    bound.secrets,
    proxy.url,
  );

  // Startup banner — make the bound and the (Tier-A) limits explicit.
  log(`wrapping: ${cmd} ${cmdArgs.join(" ")}`);
  log(`bound[${bound.server}] net=[${bound.net.join(", ") || "none"}] fs=[${bound.fs.join(", ") || "none"}] secrets=[${bound.secrets.join(", ") || "none"}]`);
  log(`egress proxy on ${proxy.url} (host_in_allowlist); HTTP(S)_PROXY set on child`);
  log(`env: granted secrets [${passedSecrets.join(", ") || "none"}]; STRIPPED ${strippedSecretShaped.length} secret-shaped var(s) [${strippedSecretShaped.join(", ") || "none"}]`);
  if (missingSecrets.length) log(`env: WARNING declared secret(s) absent from gate env: ${missingSecrets.join(", ")}`);
  if (bound.fs.length) log(`fs sandbox: NOT enforced in Tier-A (path tool-args ARE gated; autonomous fs by the child is NOT bounded — that needs the Tier-B OS sandbox)`);

  const child = spawn(cmd, cmdArgs, { env, stdio: ["pipe", "pipe", "inherit"] });
  child.on("error", (e) => {
    log(`failed to spawn child: ${e.message}`);
    proxy.close();
    process.exit(1);
  });
  child.on("exit", (code) => {
    proxy.close();
    process.exit(code ?? 0);
  });

  const toAgent = (obj: unknown) => process.stdout.write(JSON.stringify(obj) + "\n");
  const toChild = (line: string) => child.stdin!.write(line + "\n");

  // child -> agent: pass everything through verbatim.
  createInterface({ input: child.stdout! }).on("line", (line) => {
    if (line.trim()) process.stdout.write(line + "\n");
  });

  // agent -> child: intercept tools/call for argument gating.
  createInterface({ input: process.stdin }).on("line", (line) => {
    const t = line.trim();
    if (!t) return;
    let msg: Msg;
    try {
      msg = JSON.parse(t);
    } catch {
      toChild(t); // not our concern; relay opaquely
      return;
    }
    if (msg.method === "tools/call") {
      const decision = gateToolCall(msg.params, bound);
      for (const n of decision.notes) log(`arg-gate note: ${n}`);
      if (!decision.allowed) {
        log(`arg-gate DENY tools/call ${msg.params?.name}: ${decision.reason}`);
        toAgent({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            content: [{ type: "text", text: `blocked by mcp-gate: ${decision.reason}` }],
            isError: true,
          },
        });
        return; // never reaches the child
      }
      log(`arg-gate allow tools/call ${msg.params?.name}`);
    }
    toChild(t);
  });

  process.stdin.on("close", () => child.stdin!.end());
}
