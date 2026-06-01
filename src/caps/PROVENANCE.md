# Vendored verified capabilities

These `.ts` files are **verified capability artifacts** synthesized by the semcom
compiler and vendored here verbatim — they are the bound this package is built on.
Each was checked against an oracle corpus (a reference implementation that is the
source of the test vectors); the vector count below is how many cases it passed.
Do not hand-edit them.

| capability | bytes | sha256 (16) | verification |
|---|---|---|---|
| `host_in_allowlist` | 2023 | `e5fd5c9c9b591324` | 27/27 — egress-allowlist keystone — SSRF/userinfo-confusion-proof |
| `path_within_root` | 985 | `928747bb0bb61a2b` | 24/24 — lexical path-containment keystone — traversal- & prefix-confusion-proof |

Each impure cap reaches its effect ONLY through an injected `caps` parameter
(never an ambient import); a static gate proves that at build time. This package
provides that parameter via the trusted host adapter, so the cap's verified bound
is enforced before any real I/O.
