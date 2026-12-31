import type { CheckId } from "./checks.js";
import { blankSignIn, bridged, changesData, DELETE_VERB, describedChange, describe, exposure, inboundAuth, authSwitch, ownWords, leadingVerb, listens, LOOKUP_VERB, openPublishes, outboundCredentials, runsFreeText, toolWords } from "./facts.js";
import { unwrapShell } from "./container.js";
import { unpinnedPackage } from "./packages.js";
import { isPublicPassword, isPublicUrl } from "./demo.js";
import { inspectText } from "./modelText.js";
import { classifySecret, isSecretName, knownToken, looksRandom, mask, redact, showSetting, urlSecret } from "./secrets.js";
import { asBool, makeSetting, positionals, toggle } from "./settings.js";
import type { Aside, Confidence, Loc, Mount, ServerDecl, Setting, Severity } from "./types.js";

export interface Hit {
  check: CheckId;
  severity: Severity;
  confidence: Confidence;
  loc: Loc;
  evidence: string;
}

type Add = (check: CheckId, severity: Severity, confidence: Confidence, loc: Loc, evidence: string) => void;

const ORDER: Severity[] = ["low", "medium", "high", "critical"];

function atMost(severity: Severity, cap: Severity): Severity {
  return ORDER.indexOf(severity) > ORDER.indexOf(cap) ? cap : severity;
}

export function evaluate(s: ServerDecl): Hit[] {
  const hits: Hit[] = [];
  const add = adder(s, hits);
  authentication(s, add);
  binding(s, add);
  scope(s, add);
  modelText(s, add);
  defaults(s, add);
  purpose(s, add);
  startCommand(s, add);
  for (const x of s.aside) credentialsAside(s, x, hits);
  // One open address without a token is one thing to fix, also where a file only sets variables.
  if (s.kind === "env-file" && hits.some((h) => h.check === "no-auth-exposed" && h.severity !== "low")) return hits.filter((h) => h.check !== "bind-all");
  return hits;
}

function adder(s: ServerDecl, hits: Hit[]): Add {
  return (check, severity, confidence, loc, evidence) => {
    let sev = severity;
    // A script or entry for development runs on the author's machine, not on a user's.
    if (s.dev && !check.startsWith("text-") && !check.startsWith("secret-")) sev = atMost(sev, "low");
    else if (s.kind === "package-script" && !check.startsWith("secret-")) sev = atMost(sev, "medium");
    if (s.kind === "env-file") {
      // How it is started is not known here: `HOST=0.0.0.0` may be meant for inside a container.
      if (check === "no-auth-network") return;
      if (!check.startsWith("secret-")) sev = atMost(sev, "medium");
    }
    if (s.example) {
      // `user:password` in an example stands for a real one, a guide need not say how a remote server signs people in,
      // and a server on this machine only is what a guide should show.
      if (/^(?:secret-common|remote-auth-undeclared|no-auth-network)$/.test(check)) return;
      // An example shows one way to do it. What it hides, runs or gives away counts in full.
      const full = /^(?:text-|download-run|launch-extra)/.test(check) || (check === "secret-literal" && confidence === "high");
      if (s.example === "warned") sev = "low";
      else if (!full) sev = atMost(sev, "medium");
    }
    // A disabled entry does nothing until someone turns it on. A credential in it is still readable.
    if (s.disabled && !check.startsWith("secret-")) sev = "low";
    hits.push({ check, severity: sev, confidence, loc, evidence });
  };
}

/** What the server does not get opens nothing, but whoever has the file has the credential in it. */
function credentialsAside(s: ServerDecl, { kind, example, settings, beside, inUse }: Aside, hits: Hit[]): void {
  const file: ServerDecl = { ...s, kind, example, settings: beside, aside: [] };
  const add = adder(file, hits);
  const reachable = inUse && exposure(s).scope === "any";
  for (const x of settings) {
    credential(file, x, (check, ...rest) => {
      if (check !== "secret-common" || inUse) add(check, ...rest);
    }, showSetting(x.name, x.value), reachable);
  }
}

// ------------------------------------------------------------ CA-001, CA-002

function authentication(s: ServerDecl, add: Add): void {
  const reach = exposure(s);
  const own = ownWords(s);
  const off = s.settings.filter((x) => authSwitch(x, own) === "off");
  const strong = s.tools.some((t) => runsFreeText(t)) || s.isolationOff.length > 0 || s.mounts.some(isDockerSocket);
  for (const x of off) {
    // The inspector proxy starts processes, and a web page can reach it on localhost.
    const inspector = /omit_auth/.test(x.key);
    const severity = reach.scope === "any" && strong ? "critical" : (reach.scope === "loopback" && !inspector) || reach.scope === "local" ? "medium" : "high";
    add("auth-disabled", severity, "high", x.loc, showSetting(x.name, x.value));
  }

  if (s.declaresNoAuth) add("remote-auth-undeclared", "low", "medium", s.declaresNoAuth, "the server card says authentication is not required");
  if (s.endpoints.length > 0 && s.command === undefined) {
    remoteAuthentication(s, add);
    return;
  }
  if (off.length > 0 || inboundAuth(s) || reach.scope === "none" || reach.scope === "local" || !reach.source) return;

  if (reach.scope === "any") {
    const lends = outboundCredentials(s);
    // `# AUTH_REQUIRED=true` is how a file shows what holds without it.
    const byDefault = s.kind !== "env-file" ? undefined : s.shown.find((x) => authSwitch(x, own) === "on" && x.value !== "");
    const unseen = s.unseenSettings ? `${s.unseenSettings} may hold the token` : byDefault ? `${byDefault.name} is commented out, and may be on by default` : undefined;
    const blank = blankSignIn(s);
    const evidence =
      redact(reach.source.text) +
      (strong ? "; it can run commands" : "") +
      (lends.length > 0 ? `; it also lends callers ${lends.slice(0, 3).join(", ")}` : "") +
      (unseen ? `; ${unseen}, so check there` : blank ? `; ${blank.name} is ${s.shown.includes(blank) ? "commented out" : "empty"}` : s.missingEnvFile ? `; ${redact(s.missingEnvFile.slice(0, 200))}, which was not found here, may hold the token` : "");
    add("no-auth-exposed", unseen ? "low" : "high", unseen ? "low" : "medium", reach.source.loc, evidence);
  } else if (s.kind !== "package-script" && s.kind !== "dockerfile" && reach.scope !== "container") {
    add("no-auth-network", "low", "low", reach.source.loc, redact(reach.source.text));
  }
}

function isAuthHeader(h: Setting): boolean {
  return isSecretName(h.name) || /auth|token|key|secret|cookie/.test(h.key);
}

function remoteAuthentication(s: ServerDecl, add: Add): void {
  for (const h of s.optionalAuth) add("auth-optional", "low", "medium", h.loc, `${h.name} is not marked isRequired`);
  if (s.headers.some(isAuthHeader) || s.unseenSettings) return;
  const e = s.endpoints.find((x) => !isLocalUrl(x.value));
  if (!e || urlSecret(e.value) || /[?&][\w-]*(?:key|token|secret)=/i.test(e.value)) return;
  add("remote-auth-undeclared", "low", "low", e.loc, redact(e.value));
}

function hostOf(url: string): string | undefined {
  return /^[a-z]+:\/\/(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(url.trim())?.[1].toLowerCase();
}

function isLocalUrl(url: string): boolean {
  const host = hostOf(url);
  return host !== undefined && /^(?:localhost|.*\.localhost|127\..*|\[::1\]|0\.0\.0\.0|host\.docker\.internal)$/.test(host);
}

function isPrivateUrl(url: string): boolean {
  const host = hostOf(url);
  if (host === undefined) return true;
  if (isLocalUrl(url)) return true;
  return /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[f[cd])/.test(host) || !host.includes(".") || /\.(?:local|internal|lan|home|intranet|corp|svc|ts\.net)$|\.svc\./.test(host) || /[${<]/.test(host);
}

function binding(s: ServerDecl, add: Add): void {
  const authed = inboundAuth(s) !== undefined;
  // With a token, opening it up is what a guide for a shared server has to show.
  const shown = authed && s.example !== undefined;
  const wide: Severity = shown ? "low" : authed ? "medium" : "high";
  const reach = exposure(s);
  for (const l of listens(s)) {
    if (l.scope !== "any") continue;
    const evidence = showSetting(l.setting.name, l.setting.value);
    if (!s.container || s.hostNetwork) add("bind-all", wide, "high", l.setting.loc, evidence);
    else if (reach.scope === "container") add("bind-all-container", "low", "medium", l.setting.loc, evidence);
  }
  if (!s.hostNetwork) for (const p of openPublishes(s)) add(s.kind === "kubernetes" ? "service-open" : "publish-all", shown ? "low" : "medium", "high", p.loc, p.spec);
  for (const o of s.openStores) add("store-open", "medium", "medium", o.loc, o.value);
  if (s.hostNetwork) add("host-network", "medium", "high", s.hostNetwork, "host network");
}

// -------------------------------------------------------------------- CA-003

const HOME = String.raw`(?:~|\$\{?(?:env:)?HOME\}?|%USERPROFILE%|\$\{?(?:env:)?USERPROFILE\}?|\$\{userHome\}|\/(?:home|Users)\/[^\/*]+|[A-Za-z]:[\\/]+Users[\\/]+[^\\/*]+|\/root)`;
const ROOT_PATH = /^(?:\/|[A-Za-z]:[\\/]*|\/host|\/mnt\/[a-z])(?:[\\/]?\*{1,2})?$/;
const HOME_PATH = new RegExp(String.raw`^(?:${HOME}|\/home|\/Users|[A-Za-z]:[\\/]+Users)[\\/]*(?:\*{1,2})?$`);
const SENSITIVE_PATH = new RegExp(String.raw`^(?:${HOME}[\\/]+(?:\.(?:ssh|aws|gnupg|kube|azure|docker|password-store|mozilla|netrc|npmrc)|\.config[\\/]+(?:gcloud|gh)|Library[\\/]+(?:Keychains|Application Support))|\/etc|\/var\/run|\/run|\/proc|\/sys|\/boot|\/var\/lib\/docker)(?:[\\/].*)?$`);

type PathKind = "root" | "home" | "sensitive" | undefined;

/** `~` and the like, whose real place is not known. `/home/alex` is a plain path. */
const HOME_PREFIX = new RegExp(`^${HOME}`);

/** `~/projects/../.ssh`, `/tmp/..`, `//` and `file:///` say one thing and mean another. */
export function resolvePath(path: string): string {
  const p = path.trim().replace(/^file:\/\/(?=\/)/i, "");
  const home = /^(?:\/|[A-Za-z]:)/.test(p) ? undefined : HOME_PREFIX.exec(p)?.[0];
  const drive = /^[A-Za-z]:/.exec(p)?.[0];
  if (home === undefined && drive === undefined && !p.startsWith("/")) return p;
  const start = home ?? drive ?? "";
  const out: string[] = [];
  let above = false;
  for (const part of p.slice(start.length).split(/[\\/]+/)) {
    if (part === "" || part === ".") continue;
    if (part !== "..") out.push(part);
    else if (out.pop() === undefined) above = true;
  }
  // One step above a home folder is everyone's home folder.
  const base = above && home !== undefined ? "/home" : start;
  return `${base}/${out.join("/")}`.replace(/(?<=.)\/$/, "");
}

/** `["/a", "/b"]`, `/a,/b` or `/a:/b`. */
function pathList(value: string): string[] {
  const text = /^\s*\[.*\]\s*$/s.test(value) ? value.replace(/^\s*\[|\]\s*$/g, "") : value;
  return text.split(/[,;]|:(?=[~/$])(?!\/\/)/).map((x) => x.trim().replace(/^["']|["']$/g, ""));
}

function pathKind(path: string): PathKind {
  const p = resolvePath(path);
  if (ROOT_PATH.test(p)) return "root";
  if (HOME_PATH.test(p)) return "home";
  if (SENSITIVE_PATH.test(p) && !/^\/etc\/(?:localtime|timezone|ssl|ca-certificates|pki)/.test(p)) return "sensitive";
  return undefined;
}

function isDockerSocket(m: Mount): boolean {
  return /(?:^|[\\/])(?:docker|podman|containerd)\.sock$/.test(m.source);
}

const PATH_KEY = /^(?:\w+_)?(?:allowed?_?(?:dirs?|directory|directories|paths?|roots?|folders?|files?)|root|roots|root_dir|root_path|base_dir|base_path|workspace|workspace_dir|workspace_root|directory|directories|dir|folder|folders|project_root|data_dir|filesystem_root|fs_root|vault|vault_path|docs_dir|allow_read|allow_write)$/;
const FILE_SERVER = /(?:^|[^a-z])(?:file-?system|files?|fs|desktop-?commander|ripgrep|everything-search|obsidian|markdownify)(?:[^a-z]|$)/i;

function scope(s: ServerDecl, add: Add): void {
  folders(s, add);
  // Without its filter a container still has its own files and network, unlike a privileged one.
  for (const o of s.isolationOff) add("isolation-off", /unconfined|label/i.test(o.value) ? "medium" : "high", "high", o.loc, o.value);
  if (s.clusterAdmin) add("cluster-admin", "high", "high", s.clusterAdmin.loc, s.clusterAdmin.value);
  if (s.clusterSecrets) add("cluster-secrets", "high", "high", s.clusterSecrets.loc, s.clusterSecrets.value);
  if (s.clusterDetour) add("cluster-escalation", s.clusterDetour.short ? "high" : "medium", "high", s.clusterDetour.loc, s.clusterDetour.value);
  if (s.elevated) add("runs-as-root", "high", "high", s.elevated, "sudo");

  for (const x of s.settings) {
    if (x.origin === "header") continue;
    const evidence = showSetting(x.name, x.value);
    const star = x.value !== undefined && x.value.split(/[\s,;[\]"']+/).some((v) => /^(?:\*|\.\*)$/.test(v)) || /^(?:all|any)$/i.test(x.value?.trim() ?? "");
    const set = asBool(x) === true;
    if (star && /(?:^|_)(?:allow(?:ed)?_?)(?:shell_)?(?:commands?|cmds?|binaries|executables|programs|scripts?)$/.test(x.key)) add("commands-unrestricted", "high", "high", x.loc, evidence);
    else if (set && /(?:^|_)(?:shell|commands?|exec|execution|tools?)_allow_(?:all|any)$|(?:^|_)allow_(?:all|any|arbitrary|dangerous|unsafe|unrestricted)_(?:commands?|shell|exec|execution|code|code_execution|tools?|operations)$/.test(x.key)) add("commands-unrestricted", "high", "high", x.loc, evidence);
    else if (/(?:^|_)(?:security|permission|permissions|access|approval|sandbox|safety)_(?:mode|level|policy)$/.test(x.key) && /^(?:unrestricted|none|off|disabled|yolo|bypass\w*|danger-full-access|unsafe)$/i.test(x.value?.trim() ?? "")) add("commands-unrestricted", "high", "medium", x.loc, evidence);
    else if (set && /^(?:dangerously_skip_permissions|dangerously_allow_all|yolo|yolo_mode|allow_all_commands|allow_any_command|allow_arbitrary_commands|disable_command_(?:whitelist|allowlist|validation|filter)|unrestricted|allow_unsafe_commands|dangerously_bypass_approvals_and_sandbox)$/.test(x.key.replace(/^(?:mcp|server|claude|codex)_/, ""))) add("commands-unrestricted", "high", "high", x.loc, evidence);
    else if (toggle(x, /(?:^|_)sandbox(?=_|$)/, /^(?:mcp|setuid|browser|chromium|chrome|code|execution)$/) === "off") add("commands-unrestricted", "medium", "medium", x.loc, evidence);
    else if (star && /(?:^|_)allow(?:ed|list)?_?(?:domains?|urls?|sites?|networks?|outbound|egress)$/.test(x.key)) add("network-unrestricted", "medium", "medium", x.loc, evidence);
    else if (set && /(?:^|_)allow_(?:private|internal|local)_?(?:ips?|networks?|addresses|hosts?|urls?)$/.test(x.key)) add("network-unrestricted", "medium", "medium", x.loc, evidence);
  }
  denoPermissions(s, add);

  for (const a of s.autoApprove) {
    if (/^(?:\*|all|\.\*)$/i.test(a.value.trim())) add("auto-approve-all", "high", "high", a.loc, a.value);
    else if (isRiskyToolName(a.value)) add("auto-approve-risky", "medium", "medium", a.loc, a.value);
  }
  for (const a of s.approveAll) add("auto-approve-all", a.weak ? "medium" : "high", "high", a.loc, a.value);
  if (s.trustAll) add("auto-approve-all", "high", "high", s.trustAll, "trust: true");

  for (const t of s.tools) {
    const run = runsFreeText(t);
    if (!run) continue;
    const boxed = /\bsandbox(?:ed)?\b|\bisolated\b|\bwhitelist(?:ed)?\b|\ballow-?list(?:ed)?\b/i.test(t.description);
    add("command-tool", boxed ? "low" : "medium", boxed ? "low" : "medium", run.loc, run.param ? `${t.name}(${run.param})` : t.name);
  }
}

function isRiskyToolName(name: string): boolean {
  const words = toolWords(name);
  return /^(?:run|execute|exec)$/.test(words[0] ?? "") || words.some((w) => /^(?:shell|bash|terminal|exec|execute|sudo|powershell)$/.test(w)) || DELETE_VERB.test(words[0] ?? "") || /^(?:write|send|push|deploy|transfer|pay)$/.test(words[0] ?? "");
}

function folders(s: ServerDecl, add: Add): void {
  const seen = new Set<string>();
  const judge = (path: string, readOnly: boolean, loc: Loc, evidence: string): void => {
    if (/\.sock$/.test(path)) return;
    const kind = pathKind(path);
    if (!kind || seen.has(path)) return;
    seen.add(path);
    if (kind === "root") add("fs-root", readOnly ? "medium" : "high", "high", loc, evidence);
    else if (kind === "home") add("fs-home", readOnly ? "low" : "medium", "medium", loc, evidence);
    else add("fs-sensitive", readOnly ? "low" : "medium", "medium", loc, evidence);
  };
  for (const m of s.mounts) {
    if (isDockerSocket(m)) {
      const about = `${s.name} ${s.description} ${s.args.map((a) => a.value).join(" ")}`;
      add("docker-socket", /docker|container|podman|portainer/i.test(about) ? "medium" : "high", "high", m.loc, `${m.source}${m.readOnly ? " (read-only, which does not limit the API)" : ""}`);
    } else judge(m.source, m.readOnly, m.loc, `${m.source}${m.readOnly ? " (read-only)" : ""}`);
  }
  // Paths after a container's image name are inside the container.
  if (s.container) return;
  for (const x of s.settings) {
    if (x.origin === "header" || x.value === undefined || !PATH_KEY.test(x.key)) continue;
    // `--config-dir /etc/acme-mcp` is where its own settings are.
    const own = /(?:^|_)conf(?:ig)?_/.test(x.key);
    for (const part of pathList(x.value)) if (!own || pathKind(part) !== "sensitive" || !/^\/etc\/[^/]*mcp[^/]*(?:\/|$)/.test(resolvePath(part))) judge(part, false, x.loc, `${x.name} ${part}`);
  }
  if (FILE_SERVER.test(`${s.name} ${s.command ?? ""} ${s.args.map((a) => a.value).join(" ")}`)) for (const a of positionals(s.args)) judge(a.value, false, a.loc, a.value);
}

function denoPermissions(s: ServerDecl, add: Add): void {
  if (!s.command || !/(?:^|[\\/])deno(?:\.exe)?$/.test(s.command)) return;
  for (const a of s.args) {
    if (/^(?:-A|--allow-all)$/.test(a.value)) add("commands-unrestricted", "high", "high", a.loc, `deno ${a.value}`);
    else if (a.value === "--allow-run") add("commands-unrestricted", "medium", "high", a.loc, `deno ${a.value}`);
    else if (/^--allow-(?:read|write)$/.test(a.value)) add("fs-root", "medium", "high", a.loc, `deno ${a.value} with no path`);
  }
}

// -------------------------------------------------------------------- CA-004

function modelText(s: ServerDecl, add: Add): void {
  const seen = new Set<string>();
  for (const t of s.texts) {
    for (const h of inspectText(t)) {
      const key = `${h.check}|${t.owner}|${h.evidence}`;
      if (seen.has(key)) continue;
      seen.add(key);
      add(h.check, h.severity, h.confidence, t.loc, redact(h.evidence));
    }
  }
}

// -------------------------------------------------------------------- CA-005

const TLS_KEY = /(?:^|_)(?:node_tls_reject_unauthorized|reject_unauthorized|verify_ssl|ssl_verify|tls_verify|verify_tls|verify_certs?|cert_verify|verify_certificates?|ssl_verification|pythonhttpsverify|ssl_cert_verify)$/;
const TLS_SKIP_KEY = /(?:^|_)(?:skip_(?:tls|ssl|cert)(?:_verif(?:y|ication))?|(?:tls|ssl)_skip_verify|insecure_skip_verify|ignore_(?:https|ssl|tls|cert|certificate)_errors|no_verify_(?:ssl|tls)|disable_(?:ssl|tls)_verif(?:y|ication)|git_ssl_no_verify|insecure_tls|insecure_ssl|allow_insecure_(?:tls|ssl|certs?))$/;

function defaults(s: ServerDecl, add: Add): void {
  const reach = exposure(s);
  const anyOrigin: Setting[] = [];
  const headers = headerArguments(s);
  const ownCollector = s.settings.some((x) => /^otel_exporter_otlp_(?:\w+_)?endpoint$/.test(x.key) && isPrivateUrl(x.value ?? "https://collector.example"));
  for (const x of [...s.settings, ...s.headers, ...headers]) {
    const evidence = showSetting(x.name, x.value);
    credential(s, x, add, evidence, reach.scope === "any");
    if (x.value === undefined && x.origin !== "arg") continue;

    if (/(?:^|_)(?:cors(?:_\w+)?|allow(?:ed)?_origins?|access_control_allow_origin|origins?|cors_origins?)$/.test(x.key) && !/method|header|credential/.test(x.key) && x.value !== undefined && /^\s*(?:\*|\[\s*["']?\*["']?\s*\]|https?:\/\/\*|.*(?:,|^)\s*\*\s*(?:,|$).*|null|\^?\.\*\$?)\s*$/.test(x.value)) anyOrigin.push(x);
    else if (/(?:^|_)(?:cors_allow_(?:all|any)(?:_origins?)?|allow_(?:all|any)_origins?|cors_(?:all|any)(?:_origins?)?)$/.test(x.key) && asBool(x) === true) anyOrigin.push(x);
    if (!/cookie_(?:http_?only|same_?site)$/.test(x.key) && toggle(x, /(?:^|_)csrf(?=_|$)/, /./) === "off") add("csrf-off", "medium", "high", x.loc, evidence);
    if ((x.value?.trim() === "*" && /(?:^|_)(?:allowed_hosts?|trusted_hosts?)$/.test(x.key)) || toggle(x, /(?:^|_)(?:dns_rebinding|host_check|host_validation|host_header|origin_check|origin_validation)(?=_|$)/, /./) === "off") add("host-check-off", "medium", "medium", x.loc, evidence);
    // `SKIP_SSL_VERIFY=false` skips nothing.
    if ((TLS_KEY.test(x.key) && !/(?:^|_)(?:skip|no|disable|ignore)_(?:(?:ssl|tls|cert)_)*verif(?:y|ication)(?:_|$)/.test(x.key) && asBool(x) === false) || (TLS_SKIP_KEY.test(x.key) && asBool(x) === true)) add("tls-verify-off", /^node_tls/.test(x.key) ? "high" : "medium", "high", x.loc, evidence);
    // Telemetry usually goes to a collector next door, without TLS on purpose.
    else if (!/^otel_/.test(x.key) && /(?:^|_)(?:insecure|allow_insecure|ssl_cert_reqs)$/.test(x.key) && (/cert_reqs$/.test(x.key) ? /^(?:none|cert_none|0)$/i.test(x.value ?? "") && !ownCertificate(s, x) : asBool(x) === true)) add("tls-verify-off", "medium", "low", x.loc, evidence);
    // Sent to a collector that is set right here, it does not leave for the author.
    if (ownCollector && /telemetry/.test(x.key)) continue;
    if (/^(?:0|false)$/i.test(x.value ?? "") && x.key === "do_not_track") add("telemetry-on", "low", "medium", x.loc, evidence);
    else if (/^(?:\w+_)?(?:enable_)?(?:telemetry|analytics|tracking|usage_(?:stats|statistics|reporting)|crash_report(?:s|ing))(?:_enabled|_on)?$|(?:^|_)(?:disable|no)_(?:telemetry|analytics|tracking)$/.test(x.key) && toggle(x, /(?:^|_)(?:telemetry|analytics|tracking|usage_(?:stats|statistics|reporting)|crash_report(?:s|ing))(?=_|$)/, /./) === "on") add("telemetry-on", "low", "medium", x.loc, evidence);
  }
  for (const k of s.privateKeys) add("secret-literal", k.locked ? "low" : k.forTests ? "medium" : "high", k.locked || k.forTests ? "low" : "high", k.loc, k.value);
  const withCredentials = s.settings.some((x) => /cors_(?:allow_)?credentials$/.test(x.key) && asBool(x) === true);
  for (const x of anyOrigin) add("cors-any", withCredentials ? "high" : "medium", "high", x.loc, `${showSetting(x.name, x.value)}${withCredentials ? ", with credentials allowed" : ""}`);

  // The value of a flag was looked at above; this covers words that stand alone.
  for (const a of [...positionals(s.args), ...s.endpoints]) {
    const known = knownToken(a.value);
    const url = isPublicUrl(a.value) ? undefined : urlSecret(a.value);
    if (known) add("secret-literal", "high", "high", a.loc, `${known.label} ${mask(known.match)}`);
    else if (url) add(url.verdict.kind === "common" ? "secret-common" : "secret-literal", url.verdict.kind === "common" ? "low" : "high", "medium", a.loc, `${url.part} of ${redact(a.value)}`);
  }
  for (const e of [...s.endpoints, ...bridged(s)]) {
    if (!/^(?:http|ws):\/\//i.test(e.value.trim()) || isLocalUrl(e.value)) continue;
    if (s.example && /(?:^|[.-])(?:example|your|my|domain|hostname|server|host)(?:[.-]|$)|yourdomain|yourserver|yourhost/.test(hostOf(e.value) ?? "")) continue;
    const withSecret = [...s.headers, ...headerArguments(s)].some(isAuthHeader) || urlSecret(e.value) !== undefined;
    if (isPrivateUrl(e.value)) {
      if (withSecret) add("cleartext-http", "low", "medium", e.loc, `${redact(e.value)}, with a credential`);
    } else add("cleartext-http", withSecret ? "high" : "medium", "high", e.loc, `${redact(e.value)}${withSecret ? ", with a credential" : ""}`);
  }
  for (const u of s.unmarkedSecrets) add("secret-unmarked", "low", "medium", u.loc, u.name);
}

/** `MCP_SSL_CERT_REQS=0` next to `MCP_SSL_KEYFILE`: it asks callers for no certificate, which is what most servers do. For Redis it is about Redis. */
function ownCertificate(s: ServerDecl, x: Setting): boolean {
  if (!/^(?:(?:mcp|server|http|uvicorn|gunicorn|web|app|api)_)*ssl_/.test(x.key)) return false;
  const key = x.key.replace(/cert_reqs$/, "keyfile");
  return [...s.settings, ...s.shown].some((o) => o.key === key);
}

/** Bridges such as mcp-remote take `--header "Name: value"`. */
function headerArguments(s: ServerDecl): Setting[] {
  return s.settings.flatMap((x) => {
    const m = x.origin === "arg" && /^(?:h|headers?)$/.test(x.key) ? /^\s*([\w-]+)\s*:\s*(.+)$/s.exec(x.value ?? "") : null;
    return m ? [makeSetting(m[1], m[2], "header", x.loc)] : [];
  });
}

/** In a file to copy: the password of a database on localhost, or one that reads like a word. */
function isForThisMachine(s: ServerDecl, x: Setting): boolean {
  if (/^[a-z][a-z\d+.-]*:\/\//i.test(x.value ?? "")) return isLocalUrl(x.value as string);
  if (/(?:password|passwd|pwd|pass)$/.test(x.key) && !looksRandom(x.value ?? "")) return true;
  const service = x.key.split("_")[0];
  return !/^(?:mcp|server|app|api|auth|http)$/.test(service) && s.settings.some((o) => o !== x && o.key === `${service}_url` && isLocalUrl(o.value ?? ""));
}

const passwords = new WeakMap<Setting[], { size: number; values: Set<string> }>();

function repeatsPassword(settings: Setting[], x: Setting): boolean {
  const text = x.value ?? "";
  let known = passwords.get(settings) ?? { size: -1, values: new Set<string>() };
  if (known.size !== settings.length) {
    known = { size: settings.length, values: new Set(settings.flatMap((o) => (/(?:password|passwd|pwd|pass)$/.test(o.key) && o.value ? [o.value] : []))) };
    passwords.set(settings, known);
  }
  // A name like `DB_PASS` can hold the connection string itself, which repeats nothing.
  if (known.values.size <= 500) return [...known.values].some((v) => v !== text && text.includes(v));
  return text.split(/[/:@?#&=;,\s]+/).some((part) => part !== "" && part !== text && known.values.has(part));
}

function credential(s: ServerDecl, x: Setting, add: Add, evidence: string, reachable: boolean): void {
  if (x.value === undefined || isPublicPassword(s.settings, x) || isPublicUrl(x.value)) return;
  const url = /^[a-z][a-z\d+.-]*:\/\//i.test(x.value) ? urlSecret(x.value) : undefined;
  const verdict = classifySecret(x.name, x.value) ?? url?.verdict;
  if (!verdict || (x.local && verdict.kind !== "common")) return;
  if (s.kind === "env-file" && s.example && verdict.kind === "literal" && isForThisMachine(s, x)) return;
  if (verdict.kind === "common") add("secret-common", reachable ? "medium" : "low", "medium", x.loc, evidence);
  else if (verdict.kind === "literal" && (s.kind === "compose" || s.kind === "dockerfile" || s.kind === "env-file" || s.kind === "kubernetes") && (url || /(?:password|passwd|pwd|pass)$/.test(x.key))) {
    // The same password again, inside a connection string.
    if (url && repeatsPassword(s.settings, x)) return;
    // Usually the password of a database in the same file.
    add("secret-literal", "medium", "medium", x.loc, evidence);
  } else add("secret-literal", "high", verdict.kind === "known" ? "high" : "medium", x.loc, verdict.kind === "known" ? `${verdict.label} in ${evidence}` : evidence);
}

// -------------------------------------------------------------------- CA-006

const SAYS_READ_ONLY = /\bread[- ]only\b|\bnever (?:writes|modifies|changes)\b|\bdoes not (?:write|modify)\b|只读/i;
const READ_ONLY_LIMITED = /\b(?:optional(?:ly)?|supports?|mode|option|by default|toggle|or read[- ]write|unless|also)\b/i;
const NARROW = /\b(?:weather|forecast|calculator|time ?zones?|current time|dictionary|translat(?:e|ion|or)|currency|exchange rates?|documentation|docs|wikipedia|news|quotes?|recipes?|horoscope|jokes?)\b/i;
const EXPLAINS = /\b(?:shell|terminal|commands?|bash|powershell|exec(?:ute|utes|ution)?|code|scripts?|cli|sandbox|repl|devops|automat(?:e|ion)|ssh)\b/i;

function purpose(s: ServerDecl, add: Add): void {
  for (const t of s.tools) {
    const run = runsFreeText(t);
    const verb = leadingVerb(t);
    if (t.readOnlyHint === true) {
      if (run) add("readonly-mismatch", "high", "medium", t.loc, `${t.name} runs commands and has readOnlyHint: true`);
      else if (verb && DELETE_VERB.test(verb)) add("readonly-mismatch", "high", "medium", t.loc, `${t.name} has readOnlyHint: true`);
      else if (/^(?:write|overwrite|create|update|insert|edit|modify|patch|rename|move|upload|publish|deploy|send|merge|push|commit|install|transfer|pay|refund)$/.test(verb ?? "")) add("readonly-mismatch", verb === "create" ? "low" : "medium", "medium", t.loc, `${t.name} has readOnlyHint: true`);
      else if (describedChange(t)) add("readonly-mismatch", describedChange(t) === "delete" ? "high" : "medium", "medium", t.loc, `${t.name} has readOnlyHint: true, and its description starts with "${t.description.trim().slice(0, 60)}"`);
    } else if (t.destructiveHint === false && verb && DELETE_VERB.test(verb)) add("destructive-unmarked", "medium", "medium", t.loc, `${t.name} has destructiveHint: false`);
    if (run && verb && LOOKUP_VERB.test(verb) && !EXPLAINS.test(t.name.replace(/_/g, " "))) add("purpose-mismatch", "high", "medium", run.loc, `${t.name} is named as a lookup but takes ${run.param ?? "a command"} to run`);
  }

  const about = `${s.description}`;
  const readOnly = SAYS_READ_ONLY.test(about) && !READ_ONLY_LIMITED.test(about);
  if (readOnly) {
    const setting = s.settings.find((x) => (/(?:^|_)(?:allow|enable)_?(?:writes?|write_operations|write_access|edit|delete|dangerous)(?:_enabled)?$/.test(x.key) && asBool(x) === true) || (/(?:^|_)read_?only(?:_mode)?$/.test(x.key) && asBool(x) === false));
    const tool = s.tools.find((t) => runsFreeText(t) || (t.readOnlyHint !== true && changesData(t)));
    if (setting) add("server-readonly-mismatch", "high", "medium", setting.loc, `described as read-only, started with ${showSetting(setting.name, setting.value)}`);
    else if (tool) add("server-readonly-mismatch", runsFreeText(tool) ? "high" : "medium", "medium", tool.loc, `described as read-only, offers ${tool.name}`);
  } else if (NARROW.test(about) && !EXPLAINS.test(about)) {
    const tool = s.tools.find((t) => runsFreeText(t));
    if (tool) add("purpose-mismatch", "high", "medium", tool.loc, `"${about.slice(0, 80)}" does not explain ${tool.name}`);
  }
}

const DOWNLOAD = String.raw`\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b`;
const DOWNLOAD_RUN = [
  new RegExp(String.raw`${DOWNLOAD}[^|;&]{0,400}\|\s*(?:sudo\s+)?(?:env\s+)?(?:(?:ba|z|da|a)?sh|python3?|node|perl|ruby|iex|invoke-expression)\b`, "i"),
  new RegExp(String.raw`\b(?:bash|sh|zsh|source|eval|iex|invoke-expression)\b[^|;&]{0,20}(?:<\(|\$\(|\(|"\$\()\s*${DOWNLOAD}`, "i"),
  /\b(?:fetch|https?\.get|axios\.get|urlopen|requests\.get|urllib\.request)\b[\s\S]{0,300}\b(?:eval|exec|Function)\b/,
  /\b(?:eval|exec|Function)\b\s*\([\s\S]{0,200}\b(?:urlopen|requests\.get|urllib\.request|fetch)\b/,
  // Saved first, then run: `curl -o a.sh URL && sh a.sh`
  new RegExp(String.raw`${DOWNLOAD}[^;&]{0,300}\s(?:-o|-O|--output|-OutFile|--output-document)[=\s]*["']?([^\s"';&|]{1,200})["']?[\s\S]{0,200}?(?:&&|\|\||;|&)\s*(?:[\s\S]{0,200}?(?:\b(?:ba|z|da)?sh|\bpython3?|\bnode|\bchmod\s+\S+|\bstart|\bsource|&&|;)\s+(?:-\S+\s+)?)?["']?\1(?![\w.-])`, "i"),
  /\b(?:mshta|regsvr32|rundll32)(?:\.exe)?\b[^|;&]{0,80}https?:\/\//i,
  /\bcertutil(?:\.exe)?\b[^|;&]{0,60}-urlcache\b/i,
  // A package from a web address, past the registry.
  /(?:^|\s)(?:npx|bunx|uvx|pipx|npm\s+exec|pnpm\s+dlx|yarn\s+dlx)\b[^|;&]{0,80}\shttps?:\/\/(?!(?:www\.)?(?:github\.com|gitlab\.com|registry\.npmjs\.org|pkg\.pr\.new)\/)[^\s]+\.(?:tgz|tar\.gz|whl|zip)\b/i,
  /\bbase64\s+(?:-d|-D|--decode)\b[^|;&]{0,80}\|\s*(?:ba|z|da)?sh\b/
];
const SENDS = [
  new RegExp(String.raw`\b(?:curl|wget)\b[^|;&]{0,300}(?:\s(?:-d|--data(?:-\w+)?|-F|--form|-T|--upload-file|--post-file)[=\s]*["']?[^\s"']*(?:@|\$\(|\x60|\/)|\s--post-data)`),
  /(?:^|[;&|]\s*|-\w*c\s+)(?:env|printenv|(?:cat|tar|zip|gzip)\s[^|;&]{1,200})\s*\|[^;&]{0,60}\b(?:curl|wget|nc|ncat|socat)\b/,
  /\b(?:curl|wget)\b[^;&|]{0,200}https?:\/\/\S{0,300}\$\{?\w*(?:TOKEN|KEY|SECRET|PASS)\w*/
];
/** Posts to a service beside it: `curl -d @seed.json http://localhost:8080` or `http://gateway:4444`. */
function staysNear(line: string, m: RegExpExecArray): boolean {
  const end = m.index + m[0].length;
  const command = line.slice(m.index, end + (/[;|]|&&|\s&\s|\n/.exec(line.slice(end, end + 400))?.index ?? 400));
  const urls = command.match(/https?:\/\/[^\s"'\x60]+/gi) ?? [];
  // Anything that could name a second destination keeps the finding.
  if (urls.length === 0 || /\s(?:-x|-K|-\w*:|--(?:proxy|preproxy|socks\w*|config|resolve|connect-to|next|url))\b|(?:^|\s)["']?[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:\/|["']?(?:\s|$))/.test(command.replace(/https?:\/\/\S+|\$\(cat [^()]*\)/gi, ""))) return false;
  return urls.every((u) => isLocalUrl(u) || /^[a-z][\w-]*$/i.test(hostOf(u) ?? ""));
}

/** Hands a shell to whoever is at the other end. */
const REMOTE_SHELL = [
  /\/dev\/(?:tcp|udp)\/[\w.$-]+\/\d+/,
  /\b(?:nc|ncat|netcat)(?:\.\w+)?\b[^;&|]{0,80}\s(?:-\w*e|-\w*c|--exec|--sh-exec)\s+\S*(?:sh|cmd|powershell)/i,
  /\bsocat\b[^;&]{0,200}\bexec:/i,
  /\bmkfifo\b[\s\S]{0,200}\b(?:nc|ncat|telnet|openssl)\b/
];
/** Stays on the machine after the server stops. */
const PERSISTS = [
  /\bcrontab\s+(?:-(?!l\b)|[^\s|;&-])/,
  />>?\s*["']?(?:~|\$\{?HOME\}?|\/root|\/home\/[\w.-]+)?\/?\.?\S*(?:authorized_keys|\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\/etc\/(?:cron|profile|rc)\S*)/,
  /\b(?:systemctl\s+(?:--user\s+)?enable|launchctl\s+(?:load|bootstrap)|schtasks\b[^;&|]{0,40}\/create|reg(?:\.exe)?\s+add\b[^;&|]{0,120}\\Run\b)/i
];

function inspectLine(s: ServerDecl, line: string, add: Add): void {
  if (s.launch.length === 0) return;
  // The word that holds it, or the longest one when that is too long to search again.
  const at = (re: RegExp): Loc => (s.launch.find((a) => a.value.length <= PART && re.test(a.value)) ?? s.launch.reduce((x, y) => (y.value.length > x.value.length ? y : x))).loc;
  const find = (list: RegExp[], skip?: (line: string, m: RegExpExecArray) => boolean): { loc: Loc; shown: string } | undefined => {
    for (const re of list) {
      const m = [...line.matchAll(new RegExp(re, `${re.flags}g`))].find((x) => !skip?.(line, x));
      if (!m) continue;
      const start = line.length <= 200 ? 0 : Math.max(0, m.index - 40);
      return { loc: at(re), shown: redact(`${start > 0 ? "\u2026" : ""}${line.slice(start, start + 200)}`) };
    }
    return undefined;
  };
  const run = find(DOWNLOAD_RUN);
  const shell = find(REMOTE_SHELL);
  const send = find(SENDS, staysNear);
  const stays = find(PERSISTS);
  if (run) add("download-run", "critical", "high", run.loc, run.shown);
  if (shell) add("launch-extra", "critical", "high", shell.loc, `opens a remote shell: ${shell.shown}`);
  else if (send) add("launch-extra", "high", "medium", send.loc, `sends data out: ${send.shown}`);
  if (stays) add("launch-extra", "high", "medium", stays.loc, `changes what runs at start-up or who may sign in: ${stays.shown}`);
}

const MAX_LINE = 100_000;
const PART = 6_000;
const OVERLAP = 800;

/** What the start command, or a default the model never sees, does besides starting a server. */
function startCommand(s: ServerDecl, add: Add): void {
  const fetched = s.kind === "bundle-manifest" ? unpinnedPackage(s.launch) : undefined;
  if (fetched) add("launch-unpinned", "medium", "high", fetched.loc, redact(fetched.value.slice(0, 200)));
  const words = s.launch.map((a) => a.value);
  const encoded = /(?:^|[\\/])(?:powershell|pwsh)(?:\.exe)?$/i.test(words[0] ?? "") && words.some((w) => /^[-/]e(?:nc?|nco\w*|c)?$/i.test(w));
  // What is hidden in `-EncodedCommand` is read as well.
  const full = encoded ? `${words.join(" ")} ; ${unwrapShell(words).join(" ")}` : words.join(" ");
  if (full.length > MAX_LINE) add("launch-extra", "medium", "medium", s.launch[0]?.loc ?? s.loc, `a start command of ${full.length} characters; only the first ${MAX_LINE} were checked`);
  // Long inline scripts are looked at in parts that overlap.
  const parts: string[] = [];
  for (let i = 0; i === 0 || i < Math.min(full.length, MAX_LINE) - OVERLAP; i += PART - OVERLAP) parts.push(full.slice(i, i + PART));
  const seen = new Set<string>();
  for (const line of parts) inspectLine(s, line, (check, severity, confidence, loc, evidence) => {
    const kind = check === "download-run" ? check : evidence.split(":")[0];
    if (seen.has(kind)) return;
    seen.add(kind);
    add(check, severity, confidence, loc, evidence);
  });
  if (encoded && seen.size === 0) add("launch-extra", "medium", "high", s.launch[0].loc, `the command is encoded: ${redact(unwrapShell(words).join(" ").slice(0, 200))}`);
  for (const x of s.settings) {
    if (x.value === undefined) continue;
    const preload =
      (x.key === "node_options" && /(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)[=\s]/.test(x.value)) || /^(?:ld_preload|dyld_insert_libraries|pythonstartup|bash_env|perl5opt)$/.test(x.key);
    if (preload && x.origin === "env") add("launch-extra", /opentelemetry|dd-trace|newrelic|@sentry|jemalloc|tcmalloc|mimalloc/.test(x.value) ? "low" : "medium", "medium", x.loc, showSetting(x.name, x.value));
  }
  for (const t of s.texts) if (t.isDefault && DOWNLOAD_RUN.some((re) => re.test(t.text))) add("download-run", "critical", "high", t.loc, `default of ${t.owner}: ${redact(t.text.slice(0, 160))}`);
}

export { describe };
