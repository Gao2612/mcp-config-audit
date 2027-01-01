import { normalizeKey } from "./settings.js";

const TOKEN_FORMATS: [string, RegExp][] = [
  ["Anthropic key", /\bsk-ant-[\w-]{20,}/],
  ["OpenRouter key", /\bsk-or-v1-[a-f\d]{48,}/i],
  ["OpenAI key", /\bsk-(?:proj-|svcacct-)?[A-Za-z\d_-]{32,}/],
  ["GitHub token", /\bgh[pousr]_[A-Za-z\d]{30,}|\bgithub_pat_[A-Za-z\d_]{40,}/],
  ["GitLab token", /\bglpat-[\w-]{20,}/],
  ["Slack token", /\bxox[abeoprs]-[\w-]{20,}|\bxapp-[\w-]{20,}/],
  ["AWS access key", /\b(?:AKIA|ASIA)[A-Z\d]{16}\b/],
  ["Google API key", /\bAIza[\w-]{35}/],
  ["Stripe key", /\b[sr]k_(?:live|test)_[A-Za-z\d]{20,}/],
  ["Hugging Face token", /\bhf_[A-Za-z\d]{30,}/],
  ["npm token", /\bnpm_[A-Za-z\d]{36}/],
  ["Notion token", /\b(?:ntn_|secret_)[A-Za-z\d]{40,}/],
  ["Tavily key", /\btvly-(?:dev-|prod-)?[A-Za-z\d]{20,}/],
  ["Groq key", /\bgsk_[A-Za-z\d]{40,}/],
  ["Perplexity key", /\bpplx-[A-Za-z\d]{32,}/],
  ["xAI key", /\bxai-[A-Za-z\d]{40,}/],
  ["Replicate token", /\br8_[A-Za-z\d]{36,}/],
  ["Linear API key", /\blin_api_[A-Za-z\d]{35,}/],
  ["Supabase token", /\bsbp_[a-f\d]{40}\b/i],
  ["DigitalOcean token", /\bdop_v1_[a-f\d]{64}\b/i],
  ["JWT", /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/],
  ["private key", /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/]
];

/** An AWS access key. */
const SHORTEST_TOKEN = 20;
const EVERY_TOKEN = TOKEN_FORMATS.map(([, re]) => new RegExp(re.source, `${re.flags}g`));

const SECRET_KEY =
  /(?:^|_)(?:token|secret|password|passwd|pwd|pass|passphrase|pat|api_?key|access_key|secret_access_key|private_key|secret_key|client_secret|auth_key|signing_key|encryption_key|master_key|admin_key|service_key|license_key|account_key|secret_value|token_value|auth|authorization|bearer|cookie|credentials?)$/;
const NOT_SECRET_KEY = /(?:^|_)(?:public|publishable|anon|max|min|num|next_public)_|(?:^|_)(?:use|has|require|enable|disable|no|skip)_/;

const PLACEHOLDER =
  /\$\{|\$\(|^\$|%\w+%|\{\{|\}\}|^\{[\w.: -]+\}$|<[^<>]+>|\[[\w -]+\]|\byour|your[_-]?|[_-]here\b|x{4,}|\*{3,}|\.{3}|…|example|placeholder|^(?:choose|pick|enter|set|insert)[_-](?:a|an|your|the|some)[_-]|replace|insert|dummy|fake|redacted|sample|^(?:op|env|file|vault|secret|keychain|aws-sm|pass|keyring|input):|^(?:none|null|undefined|todo|tbd|token|key|string|value|n\/a|optional|required)$|^-+$/i;

const COMMON = /^(?:admin|root|password|passw0rd|pass|postgres|mysql|redis|mongo|guest|user|test|testing|demo|default|secret|changeme|change[_-]?me.*|change[_-]?this.*|letmein|qwerty|minioadmin|dev|devtoken|dev[_-](?:token|secret|key|password)|neo4j|elastic|1234\d*|admin123|password\d+|test[_-]?(?:token|key|secret))$/i;

/** `ACME_KEY` may be anything; its value decides. */
const MAYBE_SECRET_KEY = /(?:^|_)key$/;
const ORDINARY_KEY = /(?:^|_)(?:sort|primary|foreign|partition|cache|hash|index|group|routing|object|bucket|hot|host|user|session|project|registry|config|setting|lookup|unique|row|map|join|order|idempotency)_key$/;

/** Long, and mixed in a way that words and identifiers are not. */
export function looksRandom(v: string): boolean {
  if (/^[\da-f]{32,}$/i.test(v)) return new Set(v).size >= 8;
  return v.length >= 20 && /^[\w~+/=.-]+$/.test(v) && /\d/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v) && new Set(v).size >= 12 && !/[-_.][a-z]{4,}[-_.]/.test(v) && !/0123456789|1234567890|abcdefgh/i.test(v);
}

const CHANGE_ME = /change[_-]?(?:me|this|in[_-]prod)/i;

/** Plain words that say what the value is for: `acme-dev-secret-for-local-use`. A passphrase does not. */
function isReadableDefault(v: string): boolean {
  return /^[a-z]+(?:[_-](?:[a-z]+|\d{1,4}))+$/.test(v) && /(?:^|[_-])(?:dev|local|test|testing|demo|beta|staging|default|smoke|development)(?:[_-]|$)/.test(v);
}

export function isSecretName(name: string): boolean {
  const key = normalizeKey(name);
  return SECRET_KEY.test(key) && !NOT_SECRET_KEY.test(key);
}

/** The name of a well-known credential format found in the text. */
export function knownToken(text: string): { label: string; match: string } | undefined {
  if (text.length < SHORTEST_TOKEN) return undefined;
  for (const [label, re] of TOKEN_FORMATS) {
    const m = re.exec(text);
    if (m && !PLACEHOLDER.test(m[0]) && new Set(m[0]).size >= 10 && !/0123456789|123456789|abcdefgh/i.test(m[0])) return { label, match: m[0] };
  }
  return undefined;
}

export type SecretVerdict =
  | { kind: "known"; label: string }
  | { kind: "literal" }
  /** `admin`, `changeme` and the like. */
  | { kind: "common" };

/** Whether the value written next to a name is a real credential. */
export function classifySecret(name: string, value: string): SecretVerdict | undefined {
  const known = knownToken(value);
  if (known) return { kind: "known", label: known.label };
  if (!isSecretName(name)) {
    const key = normalizeKey(name);
    return MAYBE_SECRET_KEY.test(key) && !ORDINARY_KEY.test(key) && !NOT_SECRET_KEY.test(key) && !PLACEHOLDER.test(value) && looksRandom(value.trim()) ? { kind: "literal" } : undefined;
  }
  const v = value.trim().replace(/^(?:bearer|basic|token)\s+/i, "");
  if (COMMON.test(v) || CHANGE_ME.test(v)) return { kind: "common" };
  if (v === "" || PLACEHOLDER.test(v) || /\s/.test(v)) return undefined;
  if (/^(?:true|false|\d{1,7})$/i.test(v) || /^(?:https?:|\/|\.\/|~)/.test(v)) return undefined;
  // `API_KEY=MY_API_KEY` names a variable or repeats the label.
  if (/^[A-Z][A-Z_]+$/.test(v) || /(?:api|access|secret|auth|private)?[_-]?(?:key|token|secret|password)$/i.test(v)) return undefined;
  if (v.length >= 6 && isReadableDefault(v)) return { kind: "common" };
  const isPassword = /(?:password|passwd|pwd|pass|passphrase)$/.test(normalizeKey(name));
  if (isPassword) return v.length >= 6 ? { kind: "literal" } : { kind: "common" };
  if (v.length < 16 || new Set(v).size < 8) return undefined;
  if (!/\d/.test(v) || !/[A-Za-z]/.test(v)) return undefined;
  if (/0123456789|1234567890|abcdefgh/i.test(v)) return undefined;
  return { kind: "literal" };
}

/** Credentials inside a URL: the user part, or a query parameter. */
export function urlSecret(url: string): { part: string; verdict: SecretVerdict } | undefined {
  const user = /^[a-z][a-z\d+.-]*:\/\/([^/?#\s@]*):([^/?#\s@]*)@/i.exec(url);
  if (user) {
    const verdict = classifySecret("password", safeDecode(user[2]));
    if (verdict) return { part: "user info", verdict };
  }
  const path = /^[a-z][a-z\d+.-]*:\/\/[^/?#\s]+([^?#\s]*)/i.exec(url)?.[1] ?? "";
  if (path.split("/").some(isSecretSegment)) return { part: "path", verdict: { kind: "literal" } };
  const query = /\?([^#]*)/.exec(url)?.[1] ?? "";
  for (const pair of query.split("&")) {
    const eq = pair.indexOf("=");
    if (eq < 1) continue;
    const name = safeDecode(pair.slice(0, eq));
    const verdict = classifySecret(/^key$/i.test(name) ? "api_key" : name, safeDecode(pair.slice(eq + 1)));
    if (verdict) return { part: `query parameter ${name}`, verdict };
  }
  return undefined;
}

/** Some services put the access key into the path. UUIDs and commit hashes are left alone. */
function isSecretSegment(segment: string): boolean {
  return segment.length >= 24 && !/^[\da-f-]+$/i.test(segment) && !PLACEHOLDER.test(segment) && looksRandom(segment);
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function mask(value: string): string {
  if (value.length < 12) return "****";
  return `${value.slice(0, 4)}****(${value.length} chars)`;
}

/** Masks every credential in a piece of evidence. Reports get pasted into issues and CI logs. */
export function redact(text: string): string {
  // Everything but a token has a name or an address in front.
  if (text.length < SHORTEST_TOKEN && !/[:=]/.test(text)) return text;
  let out = text;
  for (const re of EVERY_TOKEN) out = out.replace(re, (m) => mask(m));
  out = out.replace(/(?<![a-z\d+.-])([a-z][a-z\d+.-]{0,30}:\/\/[^/?#\s:@]*:)([^/?#\s@]+)(@)/gi, "$1****$3");
  out = out.replace(/([?&;]|^|[\s"',])([\w.-]+)=([^&\s"']+)/g, (whole, pre: string, name: string, value: string) =>
    (isSecretName(name) || /^key$/i.test(name)) && value !== "****" && !value.startsWith("****") ? `${pre}${name}=${mask(value)}` : whole
  );
  out = out.replace(/(?<=:\/\/[^\s/?#]{1,253}(?:\/[^\s?#]{0,500})?\/)[\w~+=.-]{24,}(?=[/?#\s]|$)/g, (m) => (isSecretSegment(m) ? mask(m) : m));
  // `--header "X-API-Key: value"`
  out = out.replace(/\b([\w-]{2,40}):\s*((?:Bearer|Basic|Token)\s+)?([^\s"',]{8,})/gi, (whole, name: string, scheme: string | undefined, value: string) =>
    isSecretName(name) && !/^\/\//.test(value) && !/[${<]/.test(value) ? `${name}: ${scheme ?? ""}${mask(value)}` : whole
  );
  return out;
}

/** `NAME=value`, with the value masked when the name says it is a credential. */
export function showSetting(name: string, value: string | undefined): string {
  if (value === undefined) return name;
  if (/^(?:true|false|none|off|on|yes|no|null|disabled?|enabled?|optional|required|anonymous|\d{1,2})?$/i.test(value.trim())) return name.startsWith("-") ? `${name} ${value}` : `${name}=${value}`;
  const shown = (isSecretName(name) || classifySecret(name, value)) && !/\$\{|^\$/.test(value) ? mask(value) : redact(value);
  return name.startsWith("-") ? `${name} ${shown}` : `${name}=${shown}`;
}
