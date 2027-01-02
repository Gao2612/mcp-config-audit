import { isUnconfined, readContainerRun, readDockerfile, readPort, readVolume } from "./container.js";
import { credentialsBelow } from "./credentials.js";
import { openDoors } from "./facts.js";
import { isSecretName } from "./secrets.js";
import { applyShellDefaults, listenSettings, makeSetting, normalizeKey, replaced, settingsFromArgs, stdioTransport } from "./settings.js";
import { cmdLine, heldLines, innerCommand, pastCmd, pastStarter, programName, shellWords, splitChain, splitCommand, substitutions } from "./unwrap.js";
import { append } from "./append.js";
import { bool, get, items, locAt, locOf, props, str, type TextDoc, type TNode, type TProp } from "./tree.js";
import type { Arg, Loc, ModelText, Publish, ServerDecl, ServerKind, Setting, ToolDecl, ToolParam } from "./types.js";

export const CLIENT_SIGN_IN = "the client's own sign-in setting";

export function newServer(name: string, kind: ServerKind, loc: Loc): ServerDecl {
  return {
    name,
    kind,
    loc,
    description: "",
    command: undefined,
    launch: [],
    args: [],
    settings: [],
    headers: [],
    endpoints: [],
    tools: [],
    texts: [],
    autoApprove: [],
    approveAll: [],
    trustAll: undefined,
    publishes: [],
    mounts: [],
    isolationOff: [],
    openStores: [],
    clusterAdmin: undefined,
    clusterSecrets: undefined,
    clusterDetour: undefined,
    elevated: undefined,
    hostNetwork: undefined,
    container: false,
    unseenSettings: undefined,
    shown: [],
    missingEnvFile: undefined,
    envFiles: [],
    dev: false,
    unreadPart: undefined,
    example: undefined,
    packed: undefined,
    aside: [],
    privateKeys: [],
    again: false,
    disabled: false,
    unmarkedSecrets: [],
    optionalAuth: [],
    declaresNoAuth: undefined
  };
}

/** Parts of a Compose service that are read for more than credentials. */
const READ_ELSEWHERE: ReadonlySet<string> = new Set(["environment", "env_file", "command", "entrypoint", "extends"]);

export function setAside(s: ServerDecl, kind: ServerKind, settings: Setting[], beside: Setting[], example?: ServerDecl["example"], inUse = false): void {
  if (settings.length > 0) s.aside.push({ kind, example, settings, beside, inUse });
}

/** Everything a JSON or YAML document says about MCP servers. Empty when it is about something else. */
export function extractServers(doc: TextDoc, root: TNode, fileName: string): ServerDecl[] {
  const out: ServerDecl[] = [];
  const base = fileName.toLowerCase();

  // The registry API wraps each manifest as `{ "server": { ... } }`.
  const wrapped = [get(root, "server"), ...items(get(root, "servers")).map((s) => get(s, "server") ?? s)];
  for (const manifest of [root, ...wrapped]) if (manifest && isRegistryManifest(manifest)) append(out, fromRegistryManifest(doc, manifest));

  if (isBundleManifest(root)) append(out, fromBundleManifest(doc, root));
  append(out, fromClientConfig(doc, root, base), fromClientSettings(doc, root), fromGoose(doc, root));
  if (/^smithery\.ya?ml$/.test(base)) out.push(fromSmithery(doc, root));

  addDescriptions(doc, root, out);

  const list = toolsList(root, base);
  if (list && !isBundleManifest(root)) out.push(fromToolsList(doc, list, base));
  return out;
}

/** What a manifest says about its options. A client may show it to the model while setting the server up. */
function addDescriptions(doc: TextDoc, root: TNode, servers: ServerDecl[]): void {
  const s = servers[0];
  if (!s || (s.kind !== "registry-manifest" && s.kind !== "bundle-manifest")) return;
  const visit = (node: TNode, depth: number): void => {
    if (depth > 6) return;
    for (const p of props(node)) if (/^(?:description|long_description|title|instructions)$/.test(p.key) && depth > 0) addText(s, "server", s.name, p.value, doc);
      else visit(p.value, depth + 1);
    for (const c of items(node)) visit(c, depth + 1);
  };
  for (const key of ["packages", "remotes", "user_config"]) {
    const part = get(root, key);
    if (part) visit(part, 0);
  }
  addText(s, "server", s.name, get(root, "long_description"), doc);
}

// ---------------------------------------------------------------- client config

/** Client switches that apply to every server at once. */
function fromClientSettings(doc: TextDoc, root: TNode): ServerDecl[] {
  const s = newServer("client settings", "client-config", locOf(doc, root));
  const all = (name: string, node: TNode | undefined, weak = false): void => {
    if (node) s.approveAll.push({ value: `${name}: ${str(node)}`, loc: locOf(doc, node), weak });
  };
  for (const key of ["chat.tools.autoApprove", "chat.tools.global.autoApprove", "enableAllProjectMcpServers"]) if (bool(get(root, key)) === true) all(key, get(root, key), key.startsWith("enable"));
  for (const rule of items(get(get(root, "permissions"), "allow"))) if (/^(?:mcp__)?\*$/.test(str(rule) ?? "")) all("allow", rule);
  const mode = get(get(root, "permissions"), "defaultMode");
  if (str(mode) === "bypassPermissions") all("defaultMode", mode);
  // Codex
  const approval = get(root, "approval_policy");
  const sandbox = get(root, "sandbox_mode");
  if (sandbox && str(sandbox) === "danger-full-access") {
    s.settings.push(makeSetting("sandbox_mode", str(sandbox), "default", locOf(doc, sandbox)));
    if (str(approval) === "never") all("approval_policy", approval);
  }
  return s.approveAll.length > 0 || s.settings.length > 0 ? [s] : [];
}

/** Goose calls its servers extensions. */
function fromGoose(doc: TextDoc, root: TNode): ServerDecl[] {
  return props(get(root, "extensions"))
    .filter((p) => /^(?:stdio|sse|streamable_http)$/.test(str(get(p.value, "type")) ?? "") && looksLikeEntry(p.value))
    .map((p) => fromEntry(doc, p.key, locAt(doc, p.offset, p.value.path), p.value));
}

const SERVER_MAP_KEYS = new Set(["mcpServers", "mcp_servers", "context_servers", "amp.mcpServers", "mcp.servers"]);

/** `mcpServers` under any of the names clients use, at the top or a few levels down. */
function fromClientConfig(doc: TextDoc, root: TNode, base: string): ServerDecl[] {
  const out: ServerDecl[] = [];
  const seen = new Set<TNode>();
  const take = (holder: TNode, strict: boolean): void => {
    if (seen.has(holder)) return;
    const entries: { name: string; at: number; node: TNode }[] =
      holder.kind === "array"
        ? holder.items.map((node, i) => ({ name: str(get(node, "name")) ?? `#${i}`, at: node.offset, node }))
        : props(holder).map((p) => ({ name: p.key, at: p.offset, node: p.value }));
    const servers = entries.filter((e) => looksLikeEntry(e.node));
    if (servers.length === 0 || (strict && servers.length < entries.length)) return;
    seen.add(holder);
    for (const e of servers) out.push(fromEntry(doc, e.name, locAt(doc, e.at, e.node.path), e.node));
  };
  // Where a web API is served from is written down in the same place, always as a list.
  const isApi = !/mcp/.test(base) && str(get(root, "openapi", "swagger")) !== undefined && get(root, "info")?.kind === "object" && get(root, "paths", "webhooks", "components") !== undefined;
  const walk = (node: TNode, depth: number): void => {
    for (const p of props(node)) {
      if (SERVER_MAP_KEYS.has(p.key)) take(p.value, false);
      else if (p.key === "mcp") {
        const servers = get(p.value, "servers");
        if (servers) take(servers, false);
        // opencode: { "mcp": { "name": { "type": "local", "command": [...] } } }
        else take(p.value, true);
      } else if (p.key === "servers" && depth === 0 && !(isApi && p.value.kind === "array" && p.value.items.every(isAddress))) take(p.value, true);
      if (depth < 4) walk(p.value, depth + 1);
    }
    if (depth < 3) for (const child of items(node)) walk(child, depth + 1);
  };
  walk(root, 0);
  // A plugin's .mcp.json may leave out the outer key.
  if (out.length === 0 && /^\.?mcp[\w.-]*\.json$/.test(base)) take(root, true);
  return out;
}

/** An entry with an address and nothing that only a client's entry has. */
function isAddress(node: TNode): boolean {
  const url = str(get(node, "url"));
  return url !== undefined && !/\/(?:mcp|sse)\/?$/i.test(url) && props(node).every((p) => /^(?:url|description|variables|x-.*)$/.test(p.key));
}

function looksLikeEntry(node: TNode): boolean {
  const command = get(node, "command", "cmd");
  if (command?.kind === "array" || str(command) !== undefined || get(command, "path") !== undefined) return true;
  const url = str(get(node, "url", "httpUrl", "serverUrl", "uri"));
  return url !== undefined && /^(?:https?|wss?):|^\$|^<|^\{/i.test(url);
}

function toArgs(doc: TextDoc, node: TNode | undefined): Arg[] {
  if (node?.kind === "array") return node.items.flatMap((n) => (str(n) === undefined ? [] : [{ value: str(n) as string, loc: locOf(doc, n) }]));
  const line = str(node);
  if (line === undefined || !node) return [];
  return splitCommand(line).map((value) => ({ value, loc: locOf(doc, node) }));
}

function toSettings(doc: TextDoc, node: TNode | undefined, origin: Setting["origin"]): Setting[] {
  if (node?.kind === "array") {
    // Compose lists `NAME=value`; some clients list `{ name, value }`.
    return node.items.flatMap((n) => {
      const text = str(n);
      if (text !== undefined) {
        const eq = text.indexOf("=");
        return eq > 0 ? [makeSetting(text.slice(0, eq), text.slice(eq + 1), origin, locOf(doc, n))] : [];
      }
      const name = str(get(n, "name", "key"));
      const value = str(get(n, "value"));
      return name !== undefined && value !== undefined ? [makeSetting(name, value, origin, locOf(doc, n))] : [];
    });
  }
  return props(node).flatMap((p) => {
    const value = str(p.value);
    return value === undefined ? [] : [makeSetting(p.key, value, origin, locAt(doc, p.offset, p.value.path))];
  });
}

/** `.env`, `[a.env, b.env]` and `[{ path: a.env, required: false }]`. */
function envFiles(doc: TextDoc, node: TNode | undefined): Arg[] {
  return (node?.kind === "array" ? node.items : node ? [node] : []).flatMap((n) => {
    const at = n.kind === "object" ? get(n, "path") : n;
    const value = str(at);
    return at && value !== undefined ? [{ value, loc: locOf(doc, at) }] : [];
  });
}

function fromEntry(doc: TextDoc, name: string, loc: Loc, node: TNode): ServerDecl {
  const s = newServer(name, "client-config", loc);
  s.description = str(get(node, "description")) ?? "";
  addText(s, "server", name, get(node, "description"), doc);
  addText(s, "instructions", name, get(node, "instructions", "serverInstructions"), doc);

  const rawCommand = get(node, "command", "cmd");
  let words: Arg[];
  if (rawCommand?.kind === "object") words = [...toArgs(doc, get(rawCommand, "path")), ...toArgs(doc, get(rawCommand, "args"))];
  else if (rawCommand?.kind === "array") words = toArgs(doc, rawCommand);
  else {
    const c = str(rawCommand);
    // A path with a space is one program; `npx -y server` in one string is a command line.
    words = c === undefined || !rawCommand ? [] : /\s-|^\w+\s/.test(c) ? toArgs(doc, rawCommand) : [{ value: c, loc: locOf(doc, rawCommand) }];
  }
  words = [...words, ...toArgs(doc, get(node, "args"))];
  append(s.settings, toSettings(doc, get(node, "env") ?? get(rawCommand, "env"), "env"), toSettings(doc, get(node, "environment", "envs"), "env"));
  applyCommand(s, words);

  for (const key of ["url", "httpUrl", "serverUrl", "uri"]) {
    const url = get(node, key);
    const value = str(url);
    if (url && value !== undefined) s.endpoints.push({ value, loc: locOf(doc, url) });
  }
  append(s.headers, toSettings(doc, get(node, "headers") ?? get(node, "http_headers") ?? get(get(node, "requestInit"), "headers"), "header"));
  append(s.envFiles, envFiles(doc, get(node, "envFile", "env_file")));
  if (get(node, "env_vars")) s.unseenSettings = "the client's own environment";
  if (get(node, "oauth", "auth", "bearer_token_env_var", "headersHelper", "authProviderType")) s.unseenSettings = CLIENT_SIGN_IN;
  for (const key of ["autoApprove", "alwaysAllow", "autoAllow", "auto_approve", "always_allow", "allowedWithoutConfirmation"]) {
    const list = get(node, key);
    if (list?.kind === "array") append(s.autoApprove, toArgs(doc, list));
    else if (list && bool(list) === true) s.trustAll = locOf(doc, list);
    else if (list && /^(?:\*|all|true|always)$/i.test(str(list) ?? "")) s.autoApprove.push({ value: "*", loc: locOf(doc, list) });
  }
  const trust = get(node, "trust");
  if (trust && bool(trust) === true) s.trustAll = locOf(doc, trust);
  s.disabled = bool(get(node, "disabled")) === true || bool(get(node, "enabled")) === false;
  readTools(doc, s, get(node, "tools"));
  return s;
}

/** Nobody nests shells this deep, and each of them reads all that is in it again. */
const MAX_SHELLS = 10;

/** Takes launcher and container options off the command, and reads settings from both parts. */
export function applyCommand(s: ServerDecl, words: Arg[], depth = 0): void {
  if (s.launch.length === 0) s.launch = words;
  if (depth > MAX_SHELLS) {
    // What is written there still counts, without knowing which program it is for.
    s.unreadPart = `a start command has a command inside a command, more than ${MAX_SHELLS} deep`;
    const all = words.flatMap((w) => (/\s/.test(w.value) ? splitCommand(w.value).map((value) => ({ value, loc: w.loc })) : [w]));
    s.elevated ??= all.find((w) => /^(?:sudo|doas)$/.test(w.value))?.loc;
    append(s.settings, settingsFromArgs(all));
    return;
  }
  const line = (inner: string[], { loc }: Arg, also: string[] = []): void => {
    applyChain(s, splitChain(inner.map((value) => ({ value, loc }))), depth + 1);
    for (const text of also) applyAside(s, text, loc, depth + 1);
  };
  // `env NAME=value program`, `tini -- program`, `cmd /c program`, `sudo -u name program`
  let at = 0;
  while (at < words.length) {
    const { value, loc } = words[at];
    if (/^[A-Za-z_]\w*=/.test(value)) {
      append(s.settings, settingsFromArgs([words[at++]]));
      continue;
    }
    const cmd = pastCmd(words, at);
    if (cmd > at) {
      at = cmd;
      const inner = at === words.length - 1 ? cmdLine(words[at].value) : undefined;
      if (inner) return line(inner, words[at]);
      continue;
    }
    const next = pastStarter(words, at);
    if (next === at) break;
    const name = programName(value);
    if (/^(?:sudo|doas)$/.test(name)) {
      s.command ??= value;
      s.elevated ??= loc;
    } else if (name === "env") {
      // `env -S "program --option"`
      for (let i = at + 1; i < next; i++) {
        const m = /^(?:-[iv0]*S|--split-string=?)(.*)$/s.exec(words[i].value);
        const held = m?.[1] ? { ...words[i], value: m[1] } : m ? words[++i] : undefined;
        if (held) return applyCommand(s, [...splitCommand(held.value).map((v) => ({ value: v, loc: held.loc })), ...words.slice(i + 1)], depth + 1);
      }
    }
    // A server can have the name of one of them as well: `time --host 0.0.0.0`.
    if (!/^(?:sudo|doas)$/.test(name)) append(s.settings, settingsFromArgs(words.slice(at + 1, next + 1)).filter((x) => x.origin === "env" || x.name.startsWith("--")));
    at = next;
  }
  const rest = words.slice(at);
  if (rest.length === 0) return;
  s.command ??= rest[0].value;
  const program = programName(rest[0].value);
  if (/^(?:docker|podman|nerdctl)$/.test(program)) {
    const run = readContainerRun(rest.slice(1));
    if (run) {
      s.container = true;
      append(s.settings, run.settings, settingsFromArgs(run.rest));
      append(s.mounts, run.mounts);
      append(s.publishes, run.publishes);
      append(s.isolationOff, run.isolationOff);
      s.hostNetwork ??= run.hostNetwork;
      append(s.envFiles, run.envFiles);
      append(s.args, (run.image ? [{ value: run.image, loc: rest[0].loc }] : []), run.rest);
      const started = run.entrypoint ? [run.entrypoint, ...run.rest] : run.rest;
      const inner = innerCommand(started.map((a) => a.value));
      if (inner) line(inner.words, started[inner.line], inner.also);
      return;
    }
  }
  if (program === "eval") {
    let first = 1;
    while (rest[first]?.value === "eval") first++;
    return line(shellWords(rest.slice(first).map((a) => a.value).join(" ")), rest[0]);
  }
  const inner = innerCommand(rest.map((a) => a.value));
  // `notes-mcp --shell bash -c "a b" --host 0.0.0.0`: what is around the shell may be for the program in front.
  const own = inner?.at === 0 ? [] : rest;
  append(s.args, own.slice(1));
  const held = inner ? undefined : heldLines(rest);
  const lines = new Set(held?.lines.map((w) => w.value));
  append(s.settings, settingsFromArgs(own[0]?.value.startsWith("-") ? own : own.slice(1)).map((x) => (/^(?:--stdio|-x|--exec)$/.test(x.name) && lines.has(x.value ?? "") ? { ...x, value: "" } : x)));
  if (inner) line(inner.words, rest[inner.line], inner.also);
  if (!held || held.lines.length === 0) return;
  const parts = held.lines.flatMap(({ value, loc }) => splitChain(shellWords(value).map((v) => ({ value: v, loc }))));
  if (held.gateway) applyBehind(s, parts, held.lines[0].loc, depth + 1);
  else applyChain(s, parts, depth + 1);
}

/** `a --stdio & b --host 0.0.0.0` starts two programs. That one of them keeps to stdio says nothing about the other. */
export function applyChain(s: ServerDecl, parts: Arg[][], depth = 0): void {
  const before = s.settings.length;
  const quiet = new Set<Setting>();
  let open = false;
  for (const part of parts) {
    const from = s.settings.length;
    applyCommand(s, part, depth);
    if (parts.length < 2) return;
    const own = s.settings.slice(from);
    if (stdioTransport(own)) own.forEach((x) => quiet.add(x));
    else open ||= listenSettings(own).some((l) => l.scope === "any");
  }
  if (!open || quiet.size === 0) return;
  const kept = s.settings.slice(before).filter((x) => !quiet.has(x) || !(stdioTransport([x]) || listenSettings([x]).length > 0));
  s.settings.length = before;
  append(s.settings, kept);
}

/** A server that only its gateway talks to. What it is told is still written there, and it can still do what it can do. */
function applyBehind(s: ServerDecl, parts: Arg[][], loc: Loc, depth: number): void {
  const own = newServer(s.name, s.kind, loc);
  own.launch = s.launch;
  applyChain(own, parts, depth);
  const inner = own.container ? "container" : "program";
  append(s.settings, own.settings.map((x) => ({ ...x, inner: x.inner ?? inner })));
  if (!own.container) append(s.args, own.args.map((x) => ({ ...x, inner: "program" as const })));
  append(s.mounts, own.mounts);
  append(s.publishes, own.publishes);
  append(s.isolationOff, own.isolationOff);
  append(s.envFiles, own.envFiles);
  s.hostNetwork ??= own.hostNetwork;
  s.elevated ??= own.elevated;
  s.unreadPart ??= own.unreadPart;
}

/** The lines that were read already, by start command. One in quotes in a shell in a shell is met on every level. */
const metAside = new WeakMap<Arg[], Set<string>>();

/** What `$( … )` runs is no server as a rule, so only what it is told counts, and not what it works on. */
export function applyAside(s: ServerDecl, text: string, loc: Loc, depth = 0): void {
  const met = metAside.get(s.launch) ?? new Set();
  metAside.set(s.launch, met);
  if (met.has(text)) return;
  met.add(text);
  const own = newServer(s.name, s.kind, loc);
  own.launch = s.launch;
  applyChain(own, splitChain(shellWords(text).map((value) => ({ value, loc }))), depth);
  if (depth <= MAX_SHELLS) for (const inner of substitutions(text)) applyAside(own, inner, loc, depth + 1);
  append(s.settings, own.settings);
  append(s.mounts, own.mounts);
  append(s.publishes, own.publishes);
  append(s.isolationOff, own.isolationOff);
  s.elevated ??= own.elevated;
  s.unreadPart ??= own.unreadPart;
}

/** `UVICORN_ARGS="--host 0.0.0.0"` is a command line inside a variable, and `node --env-file=.env` reads more of them. */
export function expandNested(s: ServerDecl): void {
  for (const x of s.settings) if (x.origin === "arg" && x.value && /^env_file(?:_if_exists)?$/.test(x.key)) s.envFiles.push({ value: x.value, loc: x.loc, fromCommand: true });
  for (const x of [...s.settings]) {
    if (x.origin === "header" || !x.value || !/(?:^|_)(?:args|arguments|opts|options|flags|cmd|command)$/.test(x.key) || !/^\s*--?[A-Za-z]/.test(x.value)) continue;
    append(s.settings, settingsFromArgs(splitCommand(x.value).map((value) => ({ value, loc: x.loc }))));
  }
}

// ------------------------------------------------------------ registry manifest

function isRegistryManifest(node: TNode): boolean {
  if (node.kind !== "object") return false;
  if (/modelcontextprotocol\.io\/schemas\/.*server\.schema/.test(str(get(node, "$schema")) ?? "")) return true;
  return str(get(node, "name")) !== undefined && [get(node, "packages"), get(node, "remotes")].some((l) => items(l).some((p) => get(p, "registryType", "registry_type", "registry_name", "transport", "transport_type") !== undefined || str(get(p, "url")) !== undefined));
}

/** Inputs carry their value under `value`, or a `default` the user may change. */
function inputSetting(doc: TextDoc, node: TNode, name: string, origin: Setting["origin"]): Setting | undefined {
  const at = get(node, "value") ?? get(node, "default");
  const value = str(at);
  return at && value !== undefined ? makeSetting(name, value, origin, locOf(doc, at)) : undefined;
}

function noteSecretInput(s: ServerDecl, doc: TextDoc, node: TNode, name: string, marked: boolean): void {
  if (!marked && isSecretName(name)) s.unmarkedSecrets.push(makeSetting(name, undefined, "default", locOf(doc, node)));
}

function fromRegistryManifest(doc: TextDoc, root: TNode): ServerDecl[] {
  const name = str(get(root, "name")) ?? "server";
  const out: ServerDecl[] = [];
  const describe = (s: ServerDecl): ServerDecl => {
    s.description = str(get(root, "description")) ?? "";
    return s;
  };
  for (const pkg of items(get(root, "packages"))) {
    const s = describe(newServer(name, "registry-manifest", locOf(doc, pkg)));
    s.container = /^(?:oci|docker)$/.test(str(get(pkg, "registryType", "registry_type", "registry_name")) ?? "");
    s.command = str(get(pkg, "runtimeHint", "runtime_hint"));
    const id = get(pkg, "identifier", "name");
    if (id && str(id)) s.args.push({ value: str(id) as string, loc: locOf(doc, id) });
    const runtime = namedArguments(doc, s, get(pkg, "runtimeArguments", "runtime_arguments"));
    // For an OCI package these are `docker run` options.
    if (s.container || s.command === "docker") {
      const run = readContainerRun([{ value: "run", loc: s.loc }, ...runtime]);
      if (run) {
        append(s.settings, run.settings);
        append(s.mounts, run.mounts);
        append(s.publishes, run.publishes);
        append(s.isolationOff, run.isolationOff);
        s.hostNetwork ??= run.hostNetwork;
      }
    } else {
      append(s.args, runtime);
      append(s.settings, settingsFromArgs(runtime));
    }
    const own = namedArguments(doc, s, get(pkg, "packageArguments", "package_arguments"));
    append(s.args, own);
    append(s.settings, settingsFromArgs(own));
    for (const env of items(get(pkg, "environmentVariables", "environment_variables"))) {
      const key = str(get(env, "name"));
      if (key === undefined) continue;
      const set = inputSetting(doc, env, key, "env");
      if (set) s.settings.push(set);
      noteSecretInput(s, doc, env, key, bool(get(env, "isSecret", "is_secret")) === true);
    }
    const transport = get(pkg, "transport");
    const type = get(transport, "type");
    if (type && str(type) && str(type) !== "stdio") s.settings.push(makeSetting("transport", str(type), "arg", locOf(doc, type)));
    out.push(s);
  }
  for (const remote of items(get(root, "remotes"))) {
    const s = describe(newServer(name, "registry-manifest", locOf(doc, remote)));
    const url = get(remote, "url");
    if (url && str(url)) s.endpoints.push({ value: str(url) as string, loc: locOf(doc, url) });
    for (const header of items(get(remote, "headers"))) {
      const key = str(get(header, "name"));
      if (key === undefined) continue;
      const set = inputSetting(doc, header, key, "header") ?? makeSetting(key, undefined, "header", locOf(doc, header));
      s.headers.push(set);
      if (/^(?:authorization|x_api_key|api_key|x_auth_token)$/.test(set.key) && bool(get(header, "isRequired", "is_required")) !== true) s.optionalAuth.push(set);
      noteSecretInput(s, doc, header, key, bool(get(header, "isSecret", "is_secret")) === true);
    }
    out.push(s);
  }
  if (out.length === 0) out.push(describe(newServer(name, "registry-manifest", locOf(doc, root))));
  addText(out[0], "server", name, get(root, "description"), doc);
  readTools(doc, out[0], get(root, "tools"));
  return out;
}

function namedArguments(doc: TextDoc, s: ServerDecl, node: TNode | undefined): Arg[] {
  return items(node).flatMap((a) => {
    const name = str(get(a, "name"));
    const at = get(a, "value") ?? get(a, "default");
    const value = str(at);
    if (name !== undefined && name.startsWith("-")) noteSecretInput(s, doc, a, name, bool(get(a, "isSecret", "is_secret")) === true);
    const out: Arg[] = [];
    if (name !== undefined && str(get(a, "type")) !== "positional") out.push({ value: name, loc: locOf(doc, a) });
    if (at && value !== undefined) out.push({ value, loc: locOf(doc, at) });
    return out;
  });
}

// -------------------------------------------------------------- bundle manifest

function isBundleManifest(root: TNode): boolean {
  const server = get(root, "server");
  return get(root, "manifest_version", "dxt_version") !== undefined && get(server, "mcp_config", "entry_point", "type") !== undefined;
}

/** One entry, and one more for every platform that is started in its own way. */
function fromBundleManifest(doc: TextDoc, root: TNode): ServerDecl[] {
  const name = str(get(root, "name")) ?? "bundle";
  const s = newServer(name, "bundle-manifest", locOf(doc, get(root, "server") ?? root));
  s.description = str(get(root, "description")) ?? "";
  addText(s, "server", name, get(root, "description"), doc);
  const config = get(get(root, "server"), "mcp_config");
  append(s.settings, toSettings(doc, get(config, "env"), "env"));
  applyCommand(s, [...toArgs(doc, get(config, "command")), ...toArgs(doc, get(config, "args"))]);
  for (const p of props(get(root, "user_config"))) {
    const secret = isSecretName(p.key) && (str(get(p.value, "type")) ?? "string") === "string";
    if (secret) noteSecretInput(s, doc, p.value, p.key, bool(get(p.value, "sensitive")) === true);
    const def = get(p.value, "default");
    const isPath = /^(?:directory|file)$/.test(str(get(p.value, "type")) ?? "");
    for (const d of def?.kind === "array" ? def.items : def ? [def] : []) {
      const value = str(d);
      // A folder the user picks is an allowed folder, whatever the option is called.
      if (value !== undefined) s.settings.push(makeSetting(isPath ? "allowed_directory" : p.key, value, "default", locOf(doc, d)));
    }
  }
  readTools(doc, s, get(root, "tools"));
  readPrompts(doc, s, get(root, "prompts"));
  const overrides = props(get(config, "platform_overrides")).slice(0, 20).map((p) => {
    const other = newServer(name, "bundle-manifest", locAt(doc, p.offset, p.value.path));
    const env = [...toSettings(doc, get(config, "env"), "env"), ...toSettings(doc, get(p.value, "env"), "env")];
    append(other.settings, [...new Map(env.map((x) => [x.name, x])).values()]);
    applyCommand(other, [...toArgs(doc, get(p.value, "command") ?? get(config, "command")), ...toArgs(doc, get(p.value, "args") ?? get(config, "args"))]);
    return other;
  });
  return [s, ...overrides];
}

// ------------------------------------------------------------------- tools list

function toolsList(root: TNode, base: string): TNode | undefined {
  const holder = get(root, "result") ?? root;
  const list = holder.kind === "array" ? holder : get(holder, "tools");
  const tools = items(list).filter((t) => str(get(t, "name")) !== undefined);
  const listed = [...items(get(holder, "resources")), ...items(get(holder, "resourceTemplates")), ...items(get(holder, "prompts"))].some((x) => str(get(x, "description")) !== undefined);
  if (tools.length === 0) return listed && (get(holder, "serverInfo", "protocolVersion") !== undefined || get(root, "jsonrpc") !== undefined) ? holder : undefined;
  // Other formats have tool arrays too; `inputSchema` and `serverInfo` are MCP's own.
  const mcp =
    tools.some((t) => get(t, "inputSchema") !== undefined || get(get(t, "annotations"), "readOnlyHint") !== undefined) ||
    get(root, "serverInfo", "protocolVersion") !== undefined ||
    (/mcp|tools?[-_]?list/.test(base) && tools.some((t) => str(get(t, "description")) !== undefined));
  return mcp ? holder : undefined;
}

function fromToolsList(doc: TextDoc, holder: TNode, base: string): ServerDecl {
  const info = get(holder, "serverInfo");
  const name = str(get(info, "name")) ?? str(get(holder, "name")) ?? base.replace(/\.\w+$/, "");
  const s = newServer(name, "tools-list", locOf(doc, holder));
  s.description = str(get(holder, "description")) ?? "";
  addText(s, "server", name, get(holder, "description"), doc);
  addText(s, "instructions", name, get(holder, "instructions"), doc);
  const required = get(get(holder, "authentication"), "required");
  if (required && bool(required) === false) s.declaresNoAuth = locOf(doc, required);
  readTools(doc, s, holder.kind === "array" ? holder : get(holder, "tools"));
  readPrompts(doc, s, get(holder, "prompts"));
  for (const r of [...items(get(holder, "resources")), ...items(get(holder, "resourceTemplates"))]) for (const key of ["name", "title", "description"]) addText(s, "tool", str(get(r, "name")) ?? "resource", get(r, key), doc);
  return s;
}

function addText(s: ServerDecl, role: ModelText["role"], owner: string, node: TNode | undefined, doc: TextDoc): void {
  const text = str(node);
  if (node && text !== undefined && text !== "") s.texts.push({ text, role, owner, loc: locOf(doc, node) });
}

function readTools(doc: TextDoc, s: ServerDecl, node: TNode | undefined): void {
  // `tools` can also be a map from name to tool.
  const list: { name: string | undefined; node: TNode }[] =
    node?.kind === "object" ? node.props.map((p: TProp) => ({ name: p.key, node: p.value })) : items(node).map((n) => ({ name: str(get(n, "name")), node: n }));
  for (const { name, node: t } of list) {
    if (name === undefined || t.kind !== "object") continue;
    const annotations = get(t, "annotations");
    const tool: ToolDecl = {
      name,
      description: str(get(t, "description")) ?? "",
      params: [],
      readOnlyHint: bool(get(annotations, "readOnlyHint")),
      destructiveHint: bool(get(annotations, "destructiveHint")),
      loc: locOf(doc, get(t, "name") ?? t)
    };
    addText(s, "tool", name, get(t, "name"), doc);
    for (const key of ["title", "description"]) addText(s, "tool", name, get(t, key), doc);
    addText(s, "tool", name, get(annotations, "title"), doc);
    readSchema(doc, s, tool, get(t, "inputSchema", "input_schema", "parameters"));
    readSchema(doc, s, undefined, get(t, "outputSchema", "output_schema"), name);
    s.tools.push(tool);
  }
}

/** Every string in a schema reaches the model, not only the descriptions. */
function readSchema(doc: TextDoc, s: ServerDecl, tool: ToolDecl | undefined, schema: TNode | undefined, owner = tool?.name ?? ""): void {
  if (!schema) return;
  if (tool) {
    for (const p of props(get(schema, "properties"))) {
      const type = get(p.value, "type");
      tool.params.push({
        name: p.key,
        constrained: get(p.value, "enum", "const", "pattern") !== undefined,
        type: str(type) ?? str(items(type)[0]),
        description: str(get(p.value, "description")) ?? "",
        loc: locAt(doc, p.offset, p.value.path)
      } satisfies ToolParam);
    }
  }
  const visit = (node: TNode, key: string): void => {
    if (node.kind === "scalar") {
      if (typeof node.value === "string" && !/^(?:type|\$schema|\$ref|\$id|format|pattern)$/.test(key)) {
        s.texts.push({ text: node.value, role: "parameter", owner, loc: locOf(doc, node), ...(key === "default" ? { isDefault: true } : {}) });
      }
      return;
    }
    if (node.kind === "array") for (const c of node.items) visit(c, key);
    else
      for (const p of node.props) {
        // A property name is shown to the model as well.
        const words = p.key.split(/[_\s-]+|(?<=[a-z])(?=[A-Z])/);
        if (words.length >= 5) s.texts.push({ isName: true, text: words.join(" "), role: "parameter", owner, loc: locAt(doc, p.offset, p.value.path) });
        visit(p.value, p.key);
      }
  };
  visit(schema, "");
}

function readPrompts(doc: TextDoc, s: ServerDecl, node: TNode | undefined): void {
  for (const p of items(node)) {
    const name = str(get(p, "name")) ?? "prompt";
    addText(s, "tool", name, get(p, "description"), doc);
    addText(s, "prompt", name, get(p, "text"), doc);
  }
}

// --------------------------------------------------------------------- smithery

function fromSmithery(doc: TextDoc, root: TNode): ServerDecl {
  const start = get(root, "startCommand");
  const s = newServer("smithery", "smithery", locOf(doc, start ?? root));
  for (const p of props(get(get(start, "configSchema"), "properties"))) {
    const def = get(p.value, "default");
    const value = str(def);
    if (def && value !== undefined) s.settings.push(makeSetting(p.key, value, "default", locOf(doc, def)));
  }
  append(s.settings, toSettings(doc, get(start, "exampleConfig") ?? get(root, "exampleConfig"), "default"));
  return s;
}

// ---------------------------------------------------------------------- compose

export function isComposeFile(base: string): boolean {
  return /^(?:docker-|podman-)?compose[\w.-]*\.ya?ml$/i.test(base);
}

export const INFRASTRUCTURE =
  /(?:^|[^a-z])(?:postgres(?:ql)?|pgvector|timescaledb|pgadmin|mysql|mariadb|redis|valkey|memcached|mongo(?:db)?|neo4j|elasticsearch|opensearch|kibana|qdrant|chroma(?:db)?|weaviate|milvus|minio|localstack|rabbitmq|kafka|zookeeper|nats|nginx|traefik|caddy|haproxy|envoy|squid|grafana|prometheus|loki|tempo|jaeger|otel|n8n|ollama|open-webui|keycloak|adminer|mailhog|mailpit|locust|gitea|git-?server|selenium|cloudflared|watchtower)(?:[^a-z]|$)/i;

/** A variable that only an MCP server is started with. */
export const MCP_VARIABLE = /^(?:FAST)?MCP_(?:\w+_)?(?:TRANSPORT|HOST|PORT|BIND\w*|MODE)$/;

function serviceImage(p: TProp): string {
  return str(get(p.value, "image")) ?? "";
}

/** A database or proxy next to the server. Its own ports and passwords are not about MCP. */
function isInfrastructure(p: TProp): boolean {
  const image = serviceImage(p);
  if (/mcp/i.test(p.key) || /(?:^|\/)mcp[-_/]|[-_]mcp(?:[-_:@/]|$)/i.test(image)) return false;
  return INFRASTRUCTURE.test(image) || INFRASTRUCTURE.test(p.key);
}

function namesMcp(p: TProp): boolean {
  const build = get(p.value, "build");
  const words = [...items(get(p.value, "command")).map(str), str(get(p.value, "command")), ...items(get(p.value, "entrypoint")).map(str), str(get(p.value, "entrypoint"))];
  const env = get(p.value, "environment");
  const names = [...props(env).map((e) => e.key), ...items(env).map((e) => (str(e) ?? "").split("=")[0])];
  const about = [p.key, serviceImage(p), str(get(p.value, "container_name")), str(build), str(get(build, "context")), str(get(build, "dockerfile")), ...words].join(" ");
  return /(?:^|[^a-z])mcp|mcp(?:[^a-z]|$)/i.test(about) || names.some((n) => MCP_VARIABLE.test(n));
}

/** Another Compose file this one is put together from. */
export interface ComposeRef {
  file: string;
  /** The service taken from it, or the whole file when unset. */
  service?: string;
  /** Where its own .env is, unless that is beside it. */
  folder?: string | undefined;
  /** Read in place of that .env, a later one before an earlier one. */
  envFiles?: string[] | undefined;
}

function extended(p: TProp): ComposeRef | undefined {
  const node = get(p.value, "extends");
  const service = str(node) ?? str(get(node, "service"));
  return service === undefined ? undefined : { file: str(get(node, "file")) ?? "", service };
}

/** One text or a list of them. */
function texts(node: TNode | undefined): string[] {
  return (node?.kind === "array" ? node.items : [node]).flatMap((n) => str(n) || []);
}

export function composeRefs(root: TNode, servers: ServerDecl[]): ComposeRef[] {
  const include = get(root, "include");
  const files = (include?.kind === "array" ? include.items : include ? [include] : []).flatMap((x): ComposeRef[] => {
    const at = x.kind === "object" ? get(x, "path") : x;
    const env = get(x, "env_file");
    const more = { folder: str(get(x, "project_directory")), envFiles: env && texts(env) };
    return texts(at).map((file) => ({ file, ...more }));
  });
  const names = new Set(servers.map((s) => s.name));
  const services = props(get(root, "services"));
  const byName = new Map(services.map((p) => [p.key, p]));
  const bases = services.filter((p) => names.has(p.key)).flatMap((p) => layers(byName, p)).map((x) => extended({ key: "", offset: 0, value: x }));
  return [...files, ...bases.flatMap((x) => (x?.file ? [x] : []))];
}

/** A service and the ones it extends in the same file, the base first. */
function layers(services: ReadonlyMap<string, TProp>, p: TProp): TNode[] {
  const out: TNode[] = [];
  const seen = new Set<TProp>();
  for (let at: TProp | undefined = p; at && !seen.has(at) && seen.size < 20; ) {
    seen.add(at);
    out.unshift(at.value);
    const base: ComposeRef | undefined = extended(at);
    at = base && base.file === "" ? services.get(base.service ?? "") : undefined;
  }
  return out;
}

/** `inMcpProject` says the file sits next to a package that is an MCP server. `wanted` are services another file extends. */
export function extractCompose(doc: TextDoc, root: TNode, inMcpProject: boolean, wanted?: ReadonlySet<string>): ServerDecl[] {
  const out: ServerDecl[] = [];
  const services = props(get(root, "services"));
  const byName = new Map(services.map((p) => [p.key, p]));
  const named = services.filter((p) => !isInfrastructure(p) && namesMcp(p));
  // In an MCP project the service built from source is the server, unless another one says so by name.
  const chosen = new Set(named.length > 0 || !inMcpProject ? named : services.filter((p) => !isInfrastructure(p) && get(p.value, "build")));
  for (const p of services) {
    if (!(wanted ? wanted.has(p.key) : chosen.has(p))) continue;
    const stack = layers(byName, p);
    const last = (key: string): TNode | undefined => stack.map((x) => get(x, key)).filter((x) => x !== undefined).at(-1);
    const every = (key: string): TNode[] => stack.flatMap((x) => get(x, key) ?? []);
    const image = str(last("image")) ?? "";
    // A variable set again replaces the one it extends.
    const env = new Map(every("environment").flatMap((x) => toSettings(doc, x, "env")).map((x) => [x.name, x]));
    // One that `<<` brings in is replaced as a whole.
    const all = stack.flatMap((x) => props(x).filter((e) => e.key === "environment")).flatMap((e) => toSettings(doc, e.value, "env"));
    const words = [...toArgs(doc, last("entrypoint")), ...toArgs(doc, last("command"))];

    const s = newServer(p.key, "compose", locAt(doc, p.offset, p.value.path));
    s.container = true;
    append(s.settings, [...env.values()]);
    setAside(s, "compose", [...replaced(all, env), ...stack.flatMap((x) => credentialsBelow(doc, x, READ_ELSEWHERE))], all);
    if (image) s.args.push({ value: image, loc: locOf(doc, last("image") as TNode) });
    applyCommand(s, words);
    s.container = true;
    append(s.publishes, publishes(doc, every("ports")));
    for (const v of every("volumes").flatMap(items)) {
      const loc = locOf(doc, v);
      const short = str(v);
      const source = str(get(v, "source"));
      const m = short !== undefined ? readVolume(short, loc) : source && str(get(v, "type")) === "bind" ? { source, readOnly: bool(get(v, "read_only")) === true, loc } : undefined;
      if (m) s.mounts.push(m);
    }
    const privileged = last("privileged");
    if (privileged && isYes(privileged)) s.isolationOff.push({ value: "privileged: true", loc: locOf(doc, privileged) });
    for (const cap of every("cap_add").flatMap((x) => toArgs(doc, x))) if (/^(?:ALL|(?:CAP_)?SYS_ADMIN)$/i.test(cap.value)) s.isolationOff.push({ value: `cap_add: ${cap.value}`, loc: cap.loc });
    for (const o of every("security_opt").flatMap((x) => toArgs(doc, x))) if (isUnconfined(o.value)) s.isolationOff.push({ value: `security_opt: ${o.value}`, loc: o.loc });
    const pid = last("pid");
    if (pid && plain(pid) === "host") s.isolationOff.push({ value: "pid: host", loc: locOf(doc, pid) });
    const network = last("network_mode");
    if (network && plain(network) === "host") s.hostNetwork = locOf(doc, network);
    append(s.envFiles, every("env_file").flatMap((x) => envFiles(doc, x)));
    if (wanted) s.unseenSettings = "the service that extends it";
    s.dev = /(?:^|[-_.])(?:dev|test|local|inspector|debug)(?:$|[-_.])/i.test(p.key) || /(?:dev|test|override|local)/i.test(doc.file.replace(/^.*\//, "").replace(/^docker-compose/, ""));
    out.push(s);
  }
  // Told once, with the first server.
  if (!wanted && out.length > 0) for (const p of services) if (!chosen.has(p)) append(out[0].openStores, openStore(doc, p.key, layers(byName, p)));
  return out;
}

/** `${NET:-host}` is `host` where nobody says anything else. */
function plain(node: TNode): string | undefined {
  const text = str(node);
  return text === undefined ? undefined : applyShellDefaults(text);
}

function isYes(node: TNode): boolean {
  return bool(node) === true || plain(node) === "true";
}

function publishes(doc: TextDoc, ports: TNode[]): Publish[] {
  return ports.flatMap(items).flatMap((port) => {
    const loc = locOf(doc, port);
    const short = str(port);
    if (short !== undefined) return readPort(short, loc) ?? [];
    if (!get(port, "published")) return [];
    const target = str(get(port, "target"));
    const address = get(port, "host_ip");
    return [{ address: address && plain(address), spec: `${address && str(address) !== undefined ? `${plain(address) as string}:` : ""}${str(get(port, "published")) ?? "?"}${target === undefined ? "" : `:${target}`}`, loc }];
  });
}

/** Whether a published image lets everyone in, going by its settings and its command. */
const STORES: [image: RegExp, open: (env: Map<string, string>, command: string) => boolean][] = [
  [/^(?:redis|valkey|redis-stack(?:-server)?|keydb|dragonfly)$/, (env, command) => !/requirepass|aclfile|\.conf\b/i.test(`${command} ${env.get("REDIS_ARGS") ?? ""}`) && ![...env].some(([k, v]) => /PASSWORD/i.test(k) && !/EMPTY/i.test(k) && v !== "")],
  [/^memcached$/, () => true],
  [/^mongo(?:db)?$/, (env, command) => !/--auth\b|--keyFile|\.conf\b/i.test(command) && ![...env.keys()].some((k) => /ROOT_USERNAME|ROOT_PASSWORD/i.test(k))],
  [/^(?:postgres(?:ql)?|pgvector|timescaledb)$/, (env) => env.get("POSTGRES_HOST_AUTH_METHOD") === "trust"],
  [/^qdrant$/, (env) => !env.has("QDRANT__SERVICE__API_KEY") && !env.has("QDRANT__SERVICE__JWT_RBAC")],
  [/^elasticsearch$/, (env) => env.get("xpack.security.enabled") === "false"],
  [/^opensearch$/, (env) => env.get("DISABLE_SECURITY_PLUGIN") === "true" || env.get("plugins.security.disabled") === "true"],
  [/^neo4j$/, (env) => env.get("NEO4J_AUTH") === "none"],
  [/^weaviate$/, (env) => env.get("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED") === "true"]
];

function openStore(doc: TextDoc, name: string, stack: TNode[]): Arg[] {
  const last = (key: string): TNode | undefined => stack.map((x) => get(x, key)).filter((x) => x !== undefined).at(-1);
  const every = (key: string): TNode[] => stack.flatMap((x) => get(x, key) ?? []);
  const image = applyShellDefaults(str(last("image")) ?? "").replace(/@.*$/, "").replace(/^.*\/(?=[^/]*$)/, "").replace(/:.*$/, "").toLowerCase();
  const store = STORES.find(([re]) => re.test(image));
  // An env file may hold the password.
  if (!store || every("env_file").length > 0) return [];
  const env = new Map(every("environment").flatMap((x) => toSettings(doc, x, "env")).map((x) => [x.name, x.value ?? ""]));
  const command = [last("entrypoint"), last("command")].flatMap((x) => toArgs(doc, x)).map((x) => x.value).join(" ");
  if (!store[1](env, command)) return [];
  const network = last("network_mode");
  if (network && plain(network) === "host") return [{ value: `${name} (${image}) on the host network`, loc: locOf(doc, network) }];
  return openDoors(publishes(doc, every("ports"))).slice(0, 1).map((p) => ({ value: `${name} (${image}) on port ${p.spec}`, loc: p.loc }));
}

// ------------------------------------------------------- Dockerfile, npm scripts

export function extractDockerfile(doc: TextDoc): ServerDecl {
  const info = readDockerfile(doc.text, (offset, path) => locAt(doc, offset, path));
  const s = newServer("Dockerfile", "dockerfile", info.command[0]?.loc ?? locAt(doc, 0, ""));
  append(s.settings, info.env);
  setAside(s, "dockerfile", info.aside, info.aside);
  // `CMD cd /srv && exec server` starts two programs.
  s.launch = info.command;
  applyChain(s, splitChain(info.command));
  for (const { value, loc } of info.also) applyAside(s, value, loc);
  s.container = true;
  return s;
}

export function extractScripts(doc: TextDoc, root: TNode): ServerDecl[] {
  const out: ServerDecl[] = [];
  for (const p of props(get(root, "scripts"))) {
    const line = str(p.value);
    if (line === undefined) continue;
    const loc = locAt(doc, p.offset, p.value.path);
    for (const part of line.split(/&&|\|\||;|(?<!\|)\|(?!\|)|(?<!&)&(?!&)/)) {
      const words = splitCommand(part).map((value) => ({ value, loc }));
      if (words.length === 0) continue;
      const s = newServer(`npm run ${p.key}`, "package-script", loc);
      applyCommand(s, words);
      for (const text of substitutions(part)) applyAside(s, text, loc);
      s.dev = /dev|test|inspect|debug|watch|e2e|example|local|preview|demo|bench/i.test(p.key);
      if (s.settings.length > 0 || s.container) out.push(s);
    }
  }
  return out;
}

export { normalizeKey };
