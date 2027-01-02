import type { Arg, Loc, Setting } from "./types.js";

/** The same few names come up again and again, in one rule after the other. */
const keys = new Map<string, string>();
const MAX_KEYS = 5000;

/** `--allow-origin`, `ALLOW_ORIGIN` and `allowOrigin` all become `allow_origin`. */
export function normalizeKey(name: string): string {
  let key = keys.get(name);
  if (key === undefined) {
    key = normalize(name);
    if (keys.size >= MAX_KEYS) keys.clear();
    if (name.length < 200) keys.set(name, key);
  }
  return key;
}

function normalize(name: string): string {
  return name
    .replace(/^-+/, "")
    .replace(/([a-z\d])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z\d]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

/** `${HOST:-0.0.0.0}` runs as `0.0.0.0` unless someone sets HOST, so the default is what counts. */
export function applyShellDefaults(value: string): string {
  return value.replace(/\$\{\w+:?-([^{}]*)\}/g, "$1");
}

export function makeSetting(name: string, value: string | undefined, origin: Setting["origin"], loc: Loc): Setting {
  const clean = value === undefined ? undefined : applyShellDefaults(value).replace(/^\s*(["'])(.*)\1\s*$/s, "$2");
  return { key: normalizeKey(name), name, value: clean, origin, loc };
}

/** The ones that a later setting of the same name takes the place of, unless it says the same. */
export function replaced(all: Setting[], kept: ReadonlyMap<string, Setting>): Setting[] {
  return all.filter((x) => {
    const last = kept.get(x.name);
    return x.value !== undefined && x.value !== "" && last !== x && last?.value !== x.value;
  });
}

const ENV_TOKEN = /^([A-Za-z_]\w*)=(.*)$/s;

/** Reads `--name value`, `--name=value`, `NAME=value` and bare flags. */
export function settingsFromArgs(args: Arg[]): Setting[] {
  const out: Setting[] = [];
  for (let i = 0; i < args.length; i++) {
    const { value, loc } = args[i];
    const env = ENV_TOKEN.exec(value);
    if (env) {
      out.push(makeSetting(env[1], env[2], "env", loc));
      continue;
    }
    if (!/^--?[A-Za-z]/.test(value)) continue;
    const eq = value.indexOf("=");
    if (eq > 0) {
      out.push(makeSetting(value.slice(0, eq), value.slice(eq + 1), "arg", loc));
      continue;
    }
    const next = args[i + 1];
    const takesNext = next !== undefined && !/^--?[A-Za-z]/.test(next.value) && !ENV_TOKEN.test(next.value);
    out.push(makeSetting(value, takesNext ? next.value : undefined, "arg", loc));
  }
  return out;
}

/** Arguments that are not flags and not the value of one. */
export function positionals(args: Arg[]): Arg[] {
  return args.filter((a, i) => !/^--?[A-Za-z]/.test(a.value) && !(i > 0 && /^--?[A-Za-z][^=]*$/.test(args[i - 1].value)));
}

const TRUE = /^(?:1|true|yes|y|on|enabled?)$/i;
const FALSE = /^(?:0|false|no|n|off|disabled?|none)$/i;

/** A bare flag, or one followed by something that is not a yes/no value, counts as set. */
export function asBool(s: Setting): boolean | undefined {
  if (s.value === undefined) return true;
  const v = s.value.trim();
  if (TRUE.test(v)) return true;
  if (FALSE.test(v)) return false;
  // `--no-auth /srv/data`: the next word belongs to something else.
  return s.origin === "arg" && !s.name.includes("=") ? true : undefined;
}

const NEGATIVE = new Set(["no", "disable", "disabled", "skip", "omit", "without", "bypass", "ignore", "optout"]);
const FILLER = new Set(["enable", "enabled", "use", "require", "required", "dangerously", "unsafe", "is", "insecure", "mode", "check", "checks", "verification", "protection", "validation", "on"]);

/**
 * Whether a setting switches a feature on or off. `subject` is the feature's
 * words; `context` is what else the name may contain. A name with any other
 * word in it is about something else, and gives undefined.
 */
export function toggle(s: Setting, subject: RegExp, context: { test(word: string): boolean }): "on" | "off" | undefined {
  if (!subject.test(s.key)) return undefined;
  const rest = s.key.replace(subject, "_").split("_").filter(Boolean);
  let negative = false;
  for (const word of rest) {
    if (NEGATIVE.has(word)) negative = !negative;
    else if (!FILLER.has(word) && !context.test(word)) return undefined;
  }
  const b = asBool(s);
  if (b === undefined) return undefined;
  return b !== negative ? "on" : "off";
}

/** Every spelling of "all interfaces" that common socket libraries accept. */
const ANY_ADDRESS = /^(?:tcp:\/\/|https?:\/\/|wss?:\/\/)?(?:0+(?:\.0+){0,3}|0x0+|\[?(?:::|(?:0+:){7}0+|::0+|::ffff:(?:0\.0\.0\.0|0+:0+))\]?|\*|\+)(?::\d+)?(?:\/.*)?$/i;
// `*.localhost` and `localhost.` resolve to loopback (RFC 6761); `::ffff:127.0.0.1` and the expanded `0:…:1` are `::1`/`127.0.0.1` in other spellings.
const LOOPBACK = /^(?:tcp:\/\/|https?:\/\/|wss?:\/\/)?(?:127(?:\.\d+){1,3}|(?:[\w-]+\.)*localhost\.?|\[?(?:::1|(?:0+:){7}0*1|::ffff:(?:127(?:\.\d+){1,3}|7f[0-9a-f]{2}:[0-9a-f]{1,4}))\]?)(?::\d+)?(?:\/.*)?$/i;
/** A Unix socket, a Windows named pipe or a Linux abstract socket: only this machine, gated by file permissions. */
const LOCAL_IPC = /^(?:(?:unix|ipc|npipe):(?:\/\/)?\S+|\\\\[.?]\\pipe\\\S+|@[\w./-]+|(?:\/|\.\.?\/|~\/)[^\s]*\.sock(?:et)?)$/i;

export type AddressScope = "any" | "loopback" | "local" | "other";

/** `0:0:0:0:0:ffff:0:0`, `0x7f.1` and `2130706433` as everyone writes them. Undefined for what is no address. */
function plainAddress(v: string): string | undefined {
  const m = v.length > 100 ? null : /^(?:[a-z][a-z\d]{1,9}:\/\/)?(?:\[([\da-f:.]+)(?:%\w+)?\]|([\da-f]*:[\da-f]*:[\da-f:.]*)(?:%\w+)?|((?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+)){0,3}))(?::\d+)?(?:\/.*)?$/i.exec(v);
  if (!m) return undefined;
  try {
    return new URL(`http://${m[3] ?? `[${m[1] ?? m[2]}]`}/`).hostname;
  } catch {
    return undefined;
  }
}

export function addressScope(value: string): AddressScope {
  const v = value.trim();
  if (LOCAL_IPC.test(v)) return "local";
  if (LOOPBACK.test(v)) return "loopback";
  if (ANY_ADDRESS.test(v)) return "any";
  // Go style: `:8080` listens on every interface.
  if (/^:\d{2,5}$/.test(v)) return "any";
  const plain = plainAddress(v);
  if (plain === undefined) return "other";
  if (/^(?:0\.0\.0\.0|\[::(?:ffff:0:0)?\])$/.test(plain)) return "any";
  return /^(?:127\.|\[::(?:1|ffff:7f[\da-f]{2}:[\da-f]{1,4})\]$)/.test(plain) ? "loopback" : "other";
}

/** `DB_HOST` is where a server connects to, not where it listens. */
const CLIENT_HOST = /(?:^|_)(?:db|database|redis|postgres|pg|mysql|mongo|mongodb|kafka|elastic|elasticsearch|opensearch|neo4j|qdrant|chroma|milvus|weaviate|ollama|smtp|imap|mail|ldap|docker|proxy|ssh|remote|target|upstream|backend|cache|queue|broker|rabbitmq|influx|clickhouse|otel|jaeger|statsd)_/;

const LISTEN_KEY =
  /^(?:(?:mcp|fastmcp|server|http|sse|uvicorn|gunicorn|streamable|streamable_http|web|app|listen|bind|transport|proxy|gateway|api|mcp_server|mcp_http|mcp_sse|mcp_proxy|node|nitro|next)_)*(?:host|hostname|bind|listen|address|addr|ip|interface|host_address|bind_address|listen_address|bind_addr|listen_addr|bind_host|listen_host|bind_ip|bind_all)$/;

/** `--socket`, `--uds`, `MCP_SOCKET_PATH`, `--pipe`: where it listens, on this machine only. A database's socket has another prefix and does not match. */
const SOCKET_KEY = /^(?:(?:mcp|fastmcp|server|http|sse|streamable|web|app|listen|transport)_)*(?:unix_?socket|socket|uds|named_?pipe|pipe|ipc)(?:_path)?$|(?:^|_)mcp_(?:server_)?(?:unix_?socket|socket|uds|named_?pipe|pipe|ipc)(?:_path)?$/;
const SOCKET_VALUE = /^(?:(?:unix|ipc|npipe):|\/|\.\.?\/|~\/|\\\\|[A-Za-z]:[\\/])|\.sock(?:et)?$/i;

/** The server calls a container engine there; it does not listen on it. */
const ENGINE_SOCKET = /(?:docker|podman|containerd|crio)(?:_engine|\.sock)$/i;

/** Settings that say which address the server listens on. */
export function listenSettings(settings: Setting[]): { setting: Setting; scope: AddressScope }[] {
  const out: { setting: Setting; scope: AddressScope }[] = [];
  for (const s of settings) {
    if (s.origin === "header" || s.value === undefined) continue;
    if (/^(?:url|uri|base_url|server_url|endpoint|http_url|b)$/.test(s.key) && /^\W*(?:\w+:\/\/)?(?:0\.0\.0\.0|\[::\])/.test(s.value)) {
      out.push({ setting: s, scope: "any" });
      continue;
    }
    if (SOCKET_KEY.test(s.key) && !ENGINE_SOCKET.test(s.value.trim()) && (SOCKET_VALUE.test(s.value.trim()) || (/(?:pipe|ipc)(?:_path)?$/.test(s.key) && !/^(?:true|false|yes|no|on|off|0|1|none|disabled|host|private|shareable)?$/i.test(s.value.trim())))) {
      out.push({ setting: s, scope: "local" });
      continue;
    }
    const vendor = /^mcp_(.+)$/.exec(s.key)?.[1] ?? s.key;
    const isListen = LISTEN_KEY.test(s.key) || LISTEN_KEY.test(vendor) || (/^h$/.test(s.key) && /[.:]/.test(s.value));
    // A project prefix (`ACME_MCP_HOST`) is fine as long as the value is one only a listener uses.
    const own = /_(?:host|hostname)$/.test(s.key) && /^\[?[\da-f]*(?:[.:][\da-f]*){2,8}\]?$/i.test(s.value.trim()) && addressScope(s.value) === "any" && !CLIENT_HOST.test(s.key);
    const prefixed = own || /(?:^|_)mcp_(?:server_)?(?:host|bind|listen)(?:_\w+)?$|_(?:bind|listen)(?:_(?:host|addr|address|ip))?$/.test(s.key);
    if (!isListen && !prefixed) continue;
    const scope = addressScope(s.value);
    if (scope !== "other" || isListen) out.push({ setting: s, scope });
  }
  return out;
}

const TRANSPORT_KEY = /^(?:\w+_)?(?:transport|transport_type|transport_mode|server_mode)$|^t$/;
const HTTP_VALUE = /^(?:sse|https?|streamable|streamable[-_]?https?|streaming[-_]?https?|http[-_]?stream(?:ing)?|websocket|ws)$/i;

/** The setting that puts the server on the network instead of stdio. */
export function networkTransport(settings: Setting[]): Setting | undefined {
  return settings.find(
    (s) =>
      (TRANSPORT_KEY.test(s.key) && s.value !== undefined && HTTP_VALUE.test(s.value.trim())) ||
      // `--sse https://…` connects to a server instead of being one.
      (s.origin === "arg" && /^(?:sse|http|streamable_?http)$/.test(s.key) && asBool(s) === true && !/^https?:\/\//i.test(s.value ?? ""))
  );
}

/** True when stdio is chosen outright. */
export function stdioTransport(settings: Setting[]): boolean {
  return settings.some((s) => (TRANSPORT_KEY.test(s.key) && s.value?.trim().toLowerCase() === "stdio") || (s.origin === "arg" && s.key === "stdio"));
}
