import { isSecretName } from "./secrets.js";
import { addressScope, asBool, listenSettings, makeSetting, networkTransport, positionals, stdioTransport, toggle, type AddressScope } from "./settings.js";
import { heldName } from "./unwrap.js";
import type { Loc, ServerDecl, Setting, ToolDecl } from "./types.js";

/** Words that may stand next to `auth` when a setting is about this server's own check. */
const AUTH_CONTEXT = /^(?:mcp|fastmcp|server|http|sse|api|proxy|gateway|inspector|transport|bearer|token|key|client|streamable|local|request|requests|session)$/;
const AUTH_WORD = /(?:^|_)(?:auth|authentication|authorization|authn)(?=_|$)/;

/** Words from the server's own name, so `ACME_AUTH=off` counts for acme-mcp and `KAFKA_AUTH=off` does not. */
export function ownWords(s: ServerDecl): Set<string> {
  const text = `${s.name} ${s.command ?? ""} ${s.args.filter((a) => !a.value.startsWith("-")).slice(0, 3).map((a) => a.value).join(" ")}`;
  return new Set(text.toLowerCase().split(/[^a-z\d]+/).filter((w) => w.length > 2));
}

const NO_WORDS = new Set<string>();

export function authSwitch(s: Setting, own: Set<string> = NO_WORDS): "on" | "off" | undefined {
  const t = toggle(s, AUTH_WORD, { test: (w: string) => AUTH_CONTEXT.test(w) || own.has(w) });
  if (t) return t;
  if (/^(?:(?:mcp|fastmcp|server|http|sse|api|proxy|gateway)_)*(?:(?:require|enforce|check|verify)_(?:token|api_?key|bearer|login|password)|(?:token|api_?key|bearer|login|password)_(?:required|check))$/.test(s.key)) {
    const b = asBool(s);
    if (b !== undefined) return b ? "on" : "off";
  }
  if (AUTH_WORD.test(s.key) && /^(?:(?:mcp|fastmcp|server|http|sse|api|proxy|gateway|transport)_)*(?:auth|authentication)(?:_(?:type|mode|method|provider|strategy|scheme))?$/.test(s.key) && s.value !== undefined) {
    if (/^(?:none|disabled?|off|anonymous|no[-_]?auth|noauth|public)$/i.test(s.value.trim())) return "off";
    if (/^(?:oauth2?|bearer|token|jwt|basic|oidc|api[-_]?key|github|google|azure|auth0|workos|clerk)\b/i.test(s.value.trim())) return "on";
  }
  if (/^(?:(?:mcp|server|http|api|proxy|gateway|dangerously)_)*allow_(?:anonymous|unauthenticated|no_auth|noauth)(?:_(?:access|requests?|users?|http))?$/.test(s.key)) {
    const b = asBool(s);
    return b === undefined ? undefined : b ? "off" : "on";
  }
  return undefined;
}

/** A credential callers have to present, as opposed to one the server uses elsewhere. */
const INBOUND = /^(?:(?:mcp|fastmcp|server|http|sse|proxy|gateway|access|admin|inbound|client|app|my|the)_)*(?:auth_token|auth_key|auth_secret|bearer_token|bearer|token|api_?key|api_?keys|api_?token|password|secret|shared_secret|auth_password|basic_auth|access_token|access_key|secret_key|api_key_file|jwt_secret|jwt_signing_key|auth_tokens?)$/;
const SIGN_IN =
  /^supergateway_api_key$|(?:^|_)(?:oauth|oidc|jwks|jwt|introspection|auth0|authkit|workos|keycloak|clerk|cognito)(?:_|$)|(?:^|_)(?:session|cookie|better_auth|next_?auth)_secret$|(?:^|_)(?:auth_(?:issuer|domain|audience|provider)|issuer_(?:url|issuer|server|domain|audience|provider))s?$|^(?:issuer|allowed_(?:users|emails|tokens|api_keys))$/;
/** A token that somebody else gave out, held to be shown to them: `GITHUB_OAUTH_TOKEN`, `PINATA_JWT`. */
const HELD = /(?:^|_)(?:oauth|jwt)_(?:\w+_)?(?:tokens?|credentials?|creds)$|_jwt$/;
const IDENTITY = /^(?:auth0|workos|keycloak|clerk|cognito)$/;
const DOOR = /^(.*?)(?:^|_)(http|sse|transport|mcp)_(?:(.+)_)?(?:token|api_?key|auth_?key|auth_?secret|access_?key|secret|password)$/;
const PLAIN = /^(?:mcp|fastmcp|server|http|sse|streamable|transport|proxy|gateway|access|admin|inbound|client|app|api|auth|bearer|shared|my|the)$/;
/** Services that servers sign in to. `DATADOG_MCP_TOKEN` is for theirs, and `ACME_MCP_TOKEN` for this one. */
const ELSEWHERE =
  /^(?:datadog|dd|otel|otlp|sentry|splunk|honeycomb|newrelic|posthog|segment|mixpanel|amplitude|grafana|elastic|elasticsearch|opensearch|github|gitlab|bitbucket|gitea|slack|discord|telegram|twilio|sendgrid|notion|linear|jira|confluence|atlassian|asana|trello|airtable|figma|stripe|paypal|shopify|hubspot|salesforce|zendesk|intercom|openai|anthropic|claude|gemini|google|azure|aws|gcp|cloudflare|vercel|netlify|heroku|supabase|firebase|neon|openstack|os|mongodb|postgres|mysql|redis|qdrant|pinecone|weaviate|huggingface|hf|cohere|mistral|groq|replicate|tavily|exa|brave|firecrawl|npm|docker|dockerhub|sonarqube|snyk|pagerduty|okta|log|logs|logging|trace|tracing|metrics|webhook|upstream|downstream|smtp|db|database)$/;

/** Whether a setting is a credential or address for signing in to this server. */
function signIn(s: ServerDecl): (x: Setting) => boolean {
  let own: Set<string> | undefined;
  const isOwn = (w: string): boolean => (own ??= doorNames(s)).has(w);
  return (x) => {
    // `HTTP_PROXY_PASSWORD` is for the way out.
    if (x.key.length > 200 || /^(?:https?|all|outbound)_proxy_/.test(x.key)) return false;
    if (INBOUND.test(x.key)) return true;
    if (HELD.test(x.key)) return false;
    const words = x.key.split("_");
    // A server for Keycloak signs in to the Keycloak it works on.
    if (SIGN_IN.test(x.key) && !words.some((w) => IDENTITY.test(w) && isOwn(w))) return true;
    const at = /^(.*?)(?:^|_)auth_(?:url|server)s?$/.exec(x.key);
    if (at) return at[1].split("_").every((w) => w === "" || PLAIN.test(w) || (isOwn(w) && !ELSEWHERE.test(w)));
    const m = DOOR.exec(x.key);
    // An API client's secret is what a server shows elsewhere.
    if (!m || /(?:^|_)api_client_secret$/.test(x.key)) return false;
    if (m[2] !== "mcp" && !/_(?:auth_?(?:token|key|secret)|bearer_token)$/.test(x.key)) return false;
    const before = m[1].split("_").filter((w) => w !== "" && !PLAIN.test(w));
    const after = (m[3] ?? "").split("_").filter((w) => w !== "" && !PLAIN.test(w));
    // `MCP_GITHUB_TOKEN` is for GitHub also when the server is called github; `MCP_ACME_SERVER_TOKEN` is for the server.
    if (after.length > 0 && !(after.every(isOwn) && /_(?:server|http|sse|transport|auth|bearer|proxy|gateway)_/.test(`${m[3]}_`))) return false;
    return before.every((w) => isOwn(w) || (m[2] === "mcp" && !ELSEWHERE.test(w)));
  };
}

/** What the server calls itself: its own name, and `DBMCP` where `DBMCP_HTTP_HOST=0.0.0.0` opens it. */
function doorNames(s: ServerDecl): Set<string> {
  const own = ownWords(s);
  // `acme-mcp /srv/github` works on something called github. Only the names in front say who the server is.
  const first = ownWords({ ...s, args: s.args.filter((a) => !a.value.startsWith("-")).slice(0, 1) });
  for (const w of own) if (ELSEWHERE.test(w) && !first.has(w)) own.delete(w);
  for (const w of [...own]) if (/^\w+mcp$/.test(w)) own.add(w.slice(0, -3));
  const opens = listens(s).filter((l) => l.scope === "any").map((l) => l.setting);
  for (const x of [...opens, ...outer(s).filter((y) => /_transport$/.test(y.key) && /^(?:http|sse|streamable[-_]?http)$/i.test(y.value ?? ""))]) {
    if (x.origin === "env") for (const w of x.key.split("_").slice(0, 1)) if (!ELSEWHERE.test(w)) own.add(w);
  }
  return own;
}

/** `ACME_AUTH_TOKEN=$(openssl rand -hex 32)`: nobody else gave out a token that is made up on the spot. An encryption key is another matter. */
function isGenerated(x: Setting): boolean {
  return /(?:^|_)(?:token|api_?key|auth_?key|auth_?secret|auth_?password)$/.test(x.key) && /^\$\(\s*(?:openssl\s+rand|uuidgen|pwgen)\b/.test(x.value?.trim() ?? "");
}

export function inboundAuth(s: ServerDecl): Setting | undefined {
  const own = signIn(s);
  return outer(s).find((x) => {
    if (authSwitch(x) === "off") return false;
    if (authSwitch(x) === "on" || isGenerated(x)) return true;
    if (x.value !== undefined && /^(?:false|none|off|disabled|0)?$/i.test(x.value.trim())) return false;
    return own(x);
  });
}

/** A sign-in that the env file has a line for, and leaves empty or commented out. */
export function blankSignIn(s: ServerDecl): Setting | undefined {
  const own = signIn(s);
  return [...outer(s).filter((x) => x.origin === "env" && x.value?.trim() === ""), ...s.shown].find((x) => isSecretName(x.name) && own(x));
}

/** Credentials the server uses towards other services. Whoever can call its tools borrows them. */
export function outboundCredentials(s: ServerDecl): string[] {
  const own = signIn(s);
  return [...new Set(s.settings.filter((x) => x.origin === "env" && !(s.kind === "env-file" && x.value === "") && isSecretName(x.name) && !own(x) && !isGenerated(x)).map((x) => x.name))];
}

/** A local program that only passes calls on to a remote server. */
export function bridged(s: ServerDecl): ServerDecl["endpoints"] {
  return /(?:^|[\s/@])(?:mcp-remote|supergateway|mcp-proxy|mcp-bridge|remote-mcp)\b/.test([s.command, ...s.args.map((a) => a.value)].join(" ")) ? s.args.filter((a) => /^(?:https?|wss?):\/\//i.test(a.value)) : [];
}

export interface Exposure {
  /** `any`: other machines can reach it. `container`: only if the port is published. */
  scope: "any" | "loopback" | "local" | "container" | "unknown" | "none";
  /** What says so. */
  source: { loc: Loc; text: string } | undefined;
}

/** What the program that others may reach is told itself. */
export function outer(s: ServerDecl): Setting[] {
  return s.settings.some((x) => x.inner) ? s.settings.filter((x) => !x.inner) : s.settings;
}

/** For a gateway, `--stdio` is the server that it opens to the network. */
function isGatewayLine(s: ServerDecl, x: Setting): boolean {
  return x.name === "--stdio" && x.value !== undefined && [s.command ?? "", ...s.args.slice(0, 20).map((a) => a.value)].some((w) => w.length < 200 && heldName(w) === "supergateway");
}

/** `supergateway --stdio "server"` takes connections from everywhere unless `--host` says otherwise. */
function openGateway(s: ServerDecl): Setting | undefined {
  const line = s.settings.find((x) => isGatewayLine(s, x));
  const own = outer(s);
  if (!line || own.some((x) => (x.key === "host" && x.origin === "arg") || (x.key === "output_transport" && x.value === "stdio"))) return undefined;
  return makeSetting("supergateway with no --host", undefined, "arg", line.loc);
}

export function listens(s: ServerDecl): { setting: Setting; scope: AddressScope }[] {
  const gateway = openGateway(s);
  if (gateway) return [{ setting: gateway, scope: "any" }];
  const settings = outer(s).filter((x) => !isGatewayLine(s, x));
  if (stdioTransport(settings)) return [];
  // An address and port on their own can only be where to listen.
  const bare = positionals(s.args.filter((a) => !a.inner))
    .filter((a) => /^(?:0\.0\.0\.0|\[::\]|\*):\d+$/.test(a.value))
    .map((a) => ({ setting: makeSetting("address", a.value, "arg", a.loc), scope: "any" as const }));
  return [...listenSettings(settings), ...bare];
}

export function openPublishes(s: ServerDecl): ServerDecl["publishes"] {
  return openDoors(s.publishes);
}

/** The ones that take connections from every address. */
export function openDoors(publishes: ServerDecl["publishes"]): ServerDecl["publishes"] {
  return publishes.filter((p) => p.address === undefined || addressScope(p.address) === "any");
}

/** Who can open a connection to the server. */
export function exposure(s: ServerDecl): Exposure {
  const found = listens(s);
  const any = found.find((l) => l.scope === "any");
  const open = openPublishes(s);
  const door = (p: ServerDecl["publishes"][number]): string => (s.kind === "kubernetes" ? p.spec : `port ${p.spec}`);
  if (s.container && !s.hostNetwork) {
    if (open.length > 0) return { scope: "any", source: { loc: open[0].loc, text: door(open[0]) } };
    // One address picked on purpose, such as a VPN's.
    const picked = s.publishes.find((p) => p.address !== undefined && addressScope(p.address) === "other");
    if (picked) return { scope: "unknown", source: { loc: picked.loc, text: door(picked) } };
    if (s.publishes.length > 0) return { scope: "loopback", source: { loc: s.publishes[0].loc, text: door(s.publishes[0]) } };
    return any ? { scope: "container", source: { loc: any.setting.loc, text: describe(any.setting) } } : { scope: "none", source: undefined };
  }
  if (any) return { scope: "any", source: { loc: any.setting.loc, text: describe(any.setting) } };
  const loop = found.find((l) => l.scope === "loopback");
  if (loop) return { scope: "loopback", source: { loc: loop.setting.loc, text: describe(loop.setting) } };
  // A socket or pipe on this machine is not a network port, even with an HTTP transport over it.
  const local = found.find((l) => l.scope === "local");
  // A port or a network address beside it is where it listens; the socket is then something else, or not the only way in.
  const beside = found.some((l) => l.scope === "other") || outer(s).some((x) => /^(?:(?:mcp|fastmcp|server|http|sse|web|app|listen)_)*port$/.test(x.key) && /^\d+$/.test(x.value?.trim() ?? ""));
  if (local && !beside) return { scope: "local", source: { loc: local.setting.loc, text: describe(local.setting) } };
  const transport = networkTransport(outer(s));
  // `mcp-proxy --transport http https://…` names the way to the remote server.
  if (transport && bridged(s).length === 0) return { scope: "unknown", source: { loc: transport.loc, text: describe(transport) } };
  return { scope: "none", source: undefined };
}

export function describe(s: Setting): string {
  if (s.value === undefined) return s.name;
  return s.name.startsWith("-") ? `${s.name} ${s.value}` : `${s.name}=${s.value}`;
}

const COMMAND_PARAM = /^(?:command|cmd|commands|argv|command_?line|shell_?command|bash_?command|shell|script|bash)$/i;
const CODE_PARAM = /^(?:code|source|expression|python_?code|js_?code|javascript|source_?code|snippet|python)$/i;
const RUN_WORDS = /\b(?:execut(?:e|es|ing)|runs?|running|spawns?|evaluat(?:e|es|ing)|evals?)\b/i;
const SHELL_NAME = /^(?:run|exec|execute|start|invoke|spawn)_?(?:a_)?(?:shell|shell_command|command|commands|cmd|bash|bash_command|terminal|terminal_command|powershell|script|process|system_command|command_line)$|^(?:sh|zsh|shell|bash|terminal|powershell|cmd|shell_exec|shell_execute|exec|system|command)$/;
const CODE_NAME = /^(?:run|exec|execute|eval|evaluate)_?(?:python|javascript|js|node|typescript|ruby|r|php|arbitrary)?_?(?:code|script|snippet|python|js|javascript)$|^(?:python|js|node)_?(?:repl|exec|eval)$|^(?:eval|evaluate|execute|exec)_?(?:js|javascript|python|py)$/;

export function toolWords(name: string): string[] {
  return name
    .replace(/([a-z\d])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z\d]+/)
    .filter(Boolean);
}

/** Whether a tool runs text it is given as a command or as code. */
export function runsFreeText(t: ToolDecl): { param: string | undefined; loc: Loc } | undefined {
  const name = toolWords(t.name).join("_");
  const named = SHELL_NAME.test(name) || CODE_NAME.test(name);
  const text = `${toolWords(t.name).join(" ")} ${t.description}`;
  for (const p of t.params) {
    if (p.constrained || (p.type !== undefined && p.type !== "string" && p.type !== "array")) continue;
    // "Script" can also mean a list of steps in the tool's own format.
    if (/^script$/i.test(p.name) && !named && !/\b(?:shell|bash|python|javascript|node|applescript|powershell|commands?|sql)\b/i.test(`${text} ${p.description}`)) continue;
    if (COMMAND_PARAM.test(p.name) && (named || (RUN_WORDS.test(text) && /\b(?:shell|bash|terminal|commands?|powershell|scripts?|cmd|process|programs?|cli)\b/i.test(text)))) return { param: p.name, loc: p.loc };
    if (CODE_PARAM.test(p.name) && RUN_WORDS.test(text) && /\b(?:python|javascript|typescript|js|node|code|scripts?|snippets?)\b/i.test(text)) return { param: p.name, loc: p.loc };
  }
  // `terminal(input)`: the name says enough, whatever the field is called.
  const free = /^(?:sh|zsh|shell|bash|terminal|powershell|cmd)$|shell|bash|terminal|_command$|^eval|^exec_/.test(name) ? t.params.find((p) => !p.constrained && (p.type === undefined || p.type === "string") && !/(?:^|_)(?:id|name|cwd|dir|directory|path|session|pid|timeout|host|description)$/i.test(p.name)) : undefined;
  if (named && free) return { param: free.name, loc: free.loc };
  // Bundle manifests list tools without their input.
  if (named && t.params.length === 0) return { param: undefined, loc: t.loc };
  return undefined;
}

const CHANGE_VERB = /^(?:delete|remove|drop|destroy|purge|wipe|erase|truncate|write|overwrite|create|update|insert|edit|modify|patch|rename|move|upload|publish|deploy|send|post|merge|push|commit|install|uninstall|kill|terminate|revoke|grant|transfer|pay|refund|cancel|execute|exec|set|add|append|replace|restart|stop|disable|reset)$/;
/** Verbs that say the tool only prepares or shows something. */
const HARMLESS_VERB = /^(?:open|preview|estimate|validate|test|plan|explain|compare|analy[sz]e|suggest|generate|build|render|simulate|draft|can|is|has|diff|summari[sz]e)$/;
export const DELETE_VERB = /^(?:delete|remove|drop|destroy|purge|wipe|erase|truncate|uninstall|kill|terminate|revoke)$/;
export const LOOKUP_VERB = /^(?:get|list|search|read|fetch|lookup|find|query|show|describe|view|check|count|browse|retrieve|calculate|convert|translate)$/;

/** The verb a tool name starts with, past a product prefix such as `jira_`. */
export function leadingVerb(t: ToolDecl): string | undefined {
  const words = toolWords(t.name);
  const at = words.slice(0, 3).findIndex((w) => CHANGE_VERB.test(w) || LOOKUP_VERB.test(w) || HARMLESS_VERB.test(w) || RUN_WORDS.test(w));
  return at >= 0 ? words[at] : undefined;
}

/** What the first words of a description say the tool does. */
export function describedChange(t: ToolDecl): "delete" | "change" | undefined {
  const start = t.description.trim().slice(0, 60).toLowerCase();
  if (/\b(?:any|arbitrary|raw)\s+sql\b/i.test(t.description) && !/\bread[- ]only\b|\bselect\b/i.test(t.description)) return "change";
  // "Updates since a date" is a noun when the tool is called list_updates.
  if (LOOKUP_VERB.test(leadingVerb(t) ?? "")) return undefined;
  if (/^(?:permanently |irreversibly |immediately )?(?:deletes?|removes?|drops?|destroys?|purges?|wipes?|erases?|truncates?|uninstalls?|terminates?|kills?)\b/.test(start)) return "delete";
  if (/^(?:writes?|overwrites?|updates?|modif(?:y|ies)|edits?|inserts?|renames?|moves?(?! (?:the |your )?(?:mouse|cursor|pointer|camera|view)\b)|uploads?|publishes|publish|deploys?|sends?|commits?|pushes|push|merges?|installs?|transfers?|pays?)\b/.test(start)) return "change";
  return undefined;
}

export function changesData(t: ToolDecl): boolean {
  const verb = leadingVerb(t);
  return verb !== undefined && CHANGE_VERB.test(verb);
}
