# @semcomhq/mcp-gate

A transparent MCP **supervisor** that bounds an *unmodifiable* server — and its
entire transitive dependency tree — **without auditing or overriding its deps.**
It's the answer for the servers `agent-auditor` flags but can't replace: a GitHub
client, a Slack client, a database driver, where the functionality *is* the
dependency tree. You don't audit the tree; you box it.

This is the **Tier-A (pure-userland, cross-platform)** core. See
[`DESIGN.md`](./DESIGN.md) for the full design, the threat model, and Tier-B
(OS-level fs sandbox + non-cooperative-egress hardening).

```bash
# the closure: the auditor derives the bound, the gate enforces it
agent-auditor config.json --policy > policy.json
mcp-gate --policy policy.json --server github -- npx -y @modelcontextprotocol/server-github

# or directly
mcp-gate --allow api.github.com --secret GITHUB_PERSONAL_ACCESS_TOKEN \
         -- npx -y @modelcontextprotocol/server-github
```

The gate is an MCP server to your agent and an MCP client to the wrapped child;
it relays JSON-RPC both ways and applies three controls. **Zero runtime npm
dependencies** — node stdlib + two vendored verified caps (`host_in_allowlist`,
`path_within_root`) that make the allow/deny decisions.

## What it enforces (Tier A)

**0. Pinned-launch gate (spawn-time, supply-chain)** — *strong, on by default.*
The gate refuses to launch an **unpinned fetch-and-run** command. `npx -y
@scope/pkg` (no version) resolves to the **latest** package and its latest
transitive tree on *every* run — exactly how a compromised release (a
shai-hulud-class npm worm) auto-executes with the agent's authority. So the gate
demands an exact version (`pkg@1.2.3`) or a local path; a bare name, a dist-tag
(`@latest`), or a **range** (`^1`, `~1.2`, `1.x`) is refused (exit 3). Covers the
whole family — `npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `uvx`, `pipx run`; a plain
binary or `node ./script` passes untouched. This is runtime enforcement of what
the auditor's `--harden` only *rewrites* — a hand-edited config can't get around
it. Override (not recommended) with `--allow-unpinned` (logs a loud warning).
*Caveat:* pinning controls **which** code is fetched, not whether the pinned
version is clean — pin **and** vendor/audit for the full guarantee.

**1. Env firewall (`--secret`)** — *strong.* The child inherits **nothing** by
default: a minimal base to execute (PATH/HOME/locale/temp), only the secret keys
you declare (values taken from the gate's own env), and the proxy vars. Every
other variable — other tokens, cloud creds, SSH agent sockets — is **stripped**,
so a dep that reads `process.env` sees only what the policy granted.

**2. Egress allowlist proxy (`--allow`)** — *best-effort.* The child's
`HTTP(S)_PROXY` points at a local proxy that runs the verified `host_in_allowlist`
on every request; a host not on the allowlist is refused (403 / closed CONNECT)
and logged. This catches a dependency's **autonomous** exfil — egress not driven
by any tool call — which the argument gate structurally can't see.

**3. MCP-argument gating** — *strong.* The gate inspects every `tools/call`
*before* it reaches the child and applies the verified caps to any URL or path
**argument**, refusing out-of-bound calls. This fully bounds the **agent-driven**
vector (a prompt-injected agent asking the server's tools to reach out of bounds),
with no OS sandbox at all.

A run wrapping a stand-in server (with a "malicious dep" that beacons home):

```
env: granted secrets [APP_TOKEN]; STRIPPED 4 secret-shaped var(s)
     [SSH_AUTH_SOCK, STARSHIP_SESSION_KEY, AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY]

  echo_call url=https://api.github.com/…   → REACHED CHILD          (allowed host)
  echo_call url=https://evil.com/exfil      ⛔ blocked (host not on net allowlist)
  echo_call path=/data/ok.txt               → REACHED CHILD          (within root)
  echo_call path=/etc/passwd                ⛔ blocked (outside root)
  beacon (autonomous, no URL arg)           → attacker.evil status=403 (blocked by proxy)
```

## Honest limits (what Tier A does NOT do)

The gate **reduces blast radius; it does not make an untrusted server trusted.**

- **Filesystem is NOT sandboxed.** Path *arguments* are gated (#3), but a dep
  doing its own `open()` is not bounded — that needs the Tier-B OS sandbox
  (landlock / sandbox-exec). The gate says so loudly at startup.
- **The egress proxy is best-effort.** It binds any client that honors proxy env
  (curl, Python `requests`, Go, node's `http`/`https`, most libraries). It does
  **not** bind node's bare global `fetch` (undici ignores `HTTP_PROXY` without an
  explicit `ProxyAgent`), nor a dep that opens a raw socket. Closing those needs
  Tier-B (a network namespace / transparent redirect).
- **The allowed egress and the granted secret are not policed.** A compromised
  github-server can still misuse its token *within* `api.github.com`.
- **No CPU/memory/fork limits** (Tier-B rlimits/cgroups).

## Usage

```
mcp-gate (--policy <file> --server <name> | [--allow <host>]… [--root <dir>]… [--secret <KEY>]…) -- <command> [args…]

  --allow  <host>   egress allowlist entry (exact host, or *.suffix). Repeatable.
  --root   <dir>    filesystem root for path-argument gating. Repeatable.
  --secret <KEY>    env key the child may hold (value from THIS process's env). Repeatable.
  --policy <file>   read the bound from an agent-auditor `--policy` JSON…
  --server <name>   …for this server name.
  --allow-unpinned  permit an unpinned fetch-and-run command (off by default).
```

Build the publishable artifact: `npm install && npm run build` → CommonJS `dist/`
(zero runtime deps). Dev: `tsx src/index.ts …`.

## Auditable surface

To trust the gate you read: its core (`policy` / `envfirewall` / `proxy` /
`arggate` / `gate` — a few hundred TS lines, zero runtime deps) and the two
vendored verified caps (already proven, see `src/caps/PROVENANCE.md`). The wrapped
server and its whole dependency tree stay **untrusted and unread** — that's the
design.

## Relationship to the rest

- `agent-auditor --policy` produces the bound this consumes (the closure).
- `@semcomhq/mcp-fs` / `@semcomhq/mcp-fetch` are the *replace* path (generic I/O
  servers); `mcp-gate` is the *wrap* path (everything else).
- All four reuse the same verified caps from the semcom compiler.
