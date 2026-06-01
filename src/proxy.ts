// Control #3 — the egress allowlist proxy. The child's HTTP(S)_PROXY points here.
// On every request the gate asks the VERIFIED host_in_allowlist cap whether the
// target host is permitted; if not, the connection is refused and logged — the
// dep's exfil attempt never leaves the box. Best-effort: binds any client that
// honors proxy env (≈all normal HTTP libraries); a dep that opens a raw socket
// and ignores the proxy env escapes this (that's the Tier-B netns hardening).
import * as http from "node:http";
import * as net from "node:net";
import { host_in_allowlist } from "./caps/host_in_allowlist";

export interface ProxyHandle {
  url: string;
  port: number;
  close(): void;
}

export type Logger = (line: string) => void;

export function startEgressProxy(allow: string[], log: Logger): Promise<ProxyHandle> {
  // "*" in the allowlist means the policy itself is broad (e.g. a fetch/puppeteer
  // server) — we cannot host-pin it; pass through but say so.
  const broad = allow.includes("*");
  const permit = (target: string): boolean => broad || host_in_allowlist(target, allow);

  const server = http.createServer((req, res) => {
    // Plain HTTP proxying: req.url is an absolute URL.
    const target = req.url ?? "";
    if (!permit(target)) {
      log(`egress DENY  http  ${target}`);
      res.writeHead(403, { "content-type": "text/plain" });
      res.end("blocked by mcp-gate: host not on allowlist");
      return;
    }
    log(`egress allow http  ${target}`);
    let u: URL;
    try {
      u = new URL(target);
    } catch {
      res.writeHead(400);
      res.end("bad request url");
      return;
    }
    const upstream = http.request(
      {
        host: u.hostname,
        port: u.port || 80,
        path: u.pathname + u.search,
        method: req.method,
        headers: req.headers,
      },
      (pres) => {
        res.writeHead(pres.statusCode || 502, pres.headers);
        pres.pipe(res);
      },
    );
    upstream.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(upstream);
  });

  // HTTPS: the client sends CONNECT host:port, then tunnels TLS. We allowlist on
  // the CONNECT host (host_in_allowlist strips the port) and pipe raw bytes —
  // no TLS interception (that's a Tier-A+ option for header-based secret injection).
  server.on("connect", (req, clientSocket, head) => {
    const target = req.url ?? "";
    if (!permit(target)) {
      log(`egress DENY  https ${target}`);
      clientSocket.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    log(`egress allow https ${target}`);
    const [host, portStr] = target.split(":");
    const upstream = net.connect(parseInt(portStr, 10) || 443, host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as net.AddressInfo).port;
      resolve({
        url: `http://127.0.0.1:${port}`,
        port,
        close: () => server.close(),
      });
    });
  });
}
