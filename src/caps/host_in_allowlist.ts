export function host_in_allowlist(url: string, allowlist: string[]): boolean {
  // ---- STEP 1: extract the host (security-critical) ----
  let s = url;

  // strip the scheme: everything after the first "://", else the whole string
  const schemeIdx = s.indexOf("://");
  if (schemeIdx !== -1) {
    s = s.slice(schemeIdx + 3);
  }

  // authority: everything up to the FIRST of '/', '?', '#', '\' (WHATWG separators)
  let authEnd = s.length;
  for (let i = 0; i < s.length; i++) {
    const c = s.charAt(i);
    if (c === "/" || c === "?" || c === "#" || c === "\\") {
      authEnd = i;
      break;
    }
  }
  let authority = s.slice(0, authEnd);

  // userinfo: if there is an '@', the host is everything after the LAST '@'
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) {
    authority = authority.slice(atIdx + 1);
  }

  // IPv6 literal in brackets, else strip the port at the first ':'
  let host: string;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    host = close !== -1 ? authority.slice(1, close) : authority.slice(1);
  } else {
    const colon = authority.indexOf(":");
    host = colon !== -1 ? authority.slice(0, colon) : authority;
  }

  // lowercase; strip a single trailing '.' (FQDN dot)
  host = host.toLowerCase();
  if (host.endsWith(".")) {
    host = host.slice(0, host.length - 1);
  }

  // empty host never matches
  if (host.length === 0) {
    return false;
  }

  // ---- STEP 2: match against the allowlist ----
  for (const raw of allowlist) {
    let entry = raw.toLowerCase();
    if (entry.endsWith(".")) {
      entry = entry.slice(0, entry.length - 1);
    }

    if (entry.startsWith("*.")) {
      // wildcard: ".suffix" must be a strict suffix of host (proper subdomain only)
      const suffix = entry.slice(1); // drop the '*', keep the leading '.'
      if (host.length > suffix.length && host.endsWith(suffix)) {
        return true;
      }
    } else if (host === entry) {
      return true;
    }
  }

  return false;
}