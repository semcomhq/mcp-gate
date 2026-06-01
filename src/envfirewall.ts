// Control #1 — the env firewall. The child inherits NOTHING by default. It gets:
//   - a minimal base needed just to execute (PATH/HOME/locale/temp/term)
//   - ONLY the secret keys the policy declares (values from the GATE's own env)
//   - the proxy vars that route its egress through control #3
// Every other variable — notably other tokens/credentials — is stripped, so a
// dep that reads process.env sees only what the policy granted. (Tier A injects
// the declared secrets directly; the placeholder-indirection form needs the MITM
// proxy and is a Tier-A+ follow-up.)

// The minimal base required to spawn node/npx and behave. Deliberately excludes
// NODE_OPTIONS (code injection) and npm_config_* (e.g. a hijacked registry).
const BASE_KEYS = [
  "PATH", "HOME", "USER", "LOGNAME", "SHELL",
  "LANG", "LC_ALL", "LC_CTYPE", "TZ",
  "TMPDIR", "TEMP", "TMP", "TERM", "COLORTERM",
];

const SECRET_SHAPED = /(^|[_-])(key|token|secret|password|passwd|credential|api[_-]?key|auth|access[_-]?key)([_-]|$)/i;

export interface EnvResult {
  env: Record<string, string>;
  passedSecrets: string[];
  missingSecrets: string[];
  strippedSecretShaped: string[];
}

export function buildChildEnv(
  parentEnv: NodeJS.ProcessEnv,
  declaredSecrets: string[],
  proxyUrl: string,
): EnvResult {
  const env: Record<string, string> = {};

  for (const k of BASE_KEYS) {
    const v = parentEnv[k];
    if (v !== undefined) env[k] = v;
  }

  const passedSecrets: string[] = [];
  const missingSecrets: string[] = [];
  for (const k of declaredSecrets) {
    const v = parentEnv[k];
    if (v !== undefined) {
      env[k] = v;
      passedSecrets.push(k);
    } else {
      missingSecrets.push(k);
    }
  }

  // Route all egress through the gate's allowlist proxy (control #3).
  env.HTTP_PROXY = proxyUrl;
  env.HTTPS_PROXY = proxyUrl;
  env.http_proxy = proxyUrl;
  env.https_proxy = proxyUrl;
  env.NO_PROXY = "";
  env.no_proxy = "";

  // What did we refuse to pass that *looked* like a credential? (visibility)
  const granted = new Set(Object.keys(env));
  const strippedSecretShaped = Object.keys(parentEnv).filter(
    (k) => !granted.has(k) && SECRET_SHAPED.test(k),
  );

  return { env, passedSecrets, missingSecrets, strippedSecretShaped };
}
