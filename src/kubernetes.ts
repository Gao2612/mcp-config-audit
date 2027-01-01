import { append } from "./append.js";
import { credentialsBelow } from "./credentials.js";
import { applyCommand, INFRASTRUCTURE, MCP_VARIABLE, newServer, setAside } from "./extract.js";
import { makeSetting, replaced } from "./settings.js";
import { bool, get, items, locAt, locOf, props, str, type TextDoc, type TNode, parseYaml } from "./tree.js";
import type { Arg, Loc, Mount, Publish, ServerDecl, Setting } from "./types.js";

/** One object of a manifest, and the file it is written in. */
export interface KubeObject {
  doc: TextDoc;
  node: TNode;
  /** Where the next object of the file starts. */
  end: number;
  /** The chart it comes from is called something else here than it calls itself. */
  alias?: { name: string; of: string };
}

interface Named extends KubeObject {
  kind: string;
  name: string;
  namespace: string;
}

/** What `kubectl apply -f folder` would take from a file. */
export function kubeObjects(doc: TextDoc, roots: TNode[]): KubeObject[] {
  return roots.flatMap((node, i) => {
    const end = roots[i + 1]?.offset ?? doc.text.length + 1;
    if (str(get(node, "kind")) === undefined || str(get(node, "apiVersion")) === undefined) return [];
    return /List$/.test(str(get(node, "kind")) as string) ? items(get(node, "items")).map((n, k, all) => ({ doc, node: n, end: all[k + 1]?.offset ?? end })) : [{ doc, node, end }];
  });
}

/** Whether something in it is for a template engine, comments aside. */
export function isTemplate(text: string): boolean {
  return text.includes("{{") && text.replace(/^[ \t]*#.*$/gm, "").includes("{{");
}

/** What can open a server to others, or give its account more rights. */
const AROUND = "(?:Service|Ingress|HTTPRoute|IngressRoute|Route|VirtualService|ClusterRole|ClusterRoleBinding)";
const IS_AROUND = new RegExp(`^kind:[ \\t]*["']?${AROUND}\\b`, "m");
const HAS_AROUND = new RegExp(`(?<![\\w-])kind["']?:[ \\t]*["']?${AROUND}\\b`);
const IS_LIST = /^kind:[ \t]*["']?\w*List\b/m;

/**
 * What a file holds that is too large to be read in full: a server, only what may matter to a server beside it, or neither.
 * Its documents are looked at one by one, up to `most` characters of those that name MCP.
 */
export function largeManifest(file: string, text: string, most: number): "server" | "around" | undefined {
  let around = false;
  let left = most;
  const next = /^---(?=[ \t\r\n]|$)/gm;
  for (let start = 0; start < text.length; ) {
    next.lastIndex = start;
    const end = next.exec(text)?.index ?? text.length;
    // Lines that say nothing are how a file is made large.
    const part = text.slice(start, end).replace(/\r\n/g, "\n").replace(/^[ \t]*(?:#.*)?\n/gm, "");
    start = end + 3;
    if (part.length < 20 || !KUBE_HINT.test(part) || !/^apiVersion:/m.test(part) || isTemplate(part)) continue;
    around ||= (IS_LIST.test(part) ? HAS_AROUND : IS_AROUND).test(part);
    if (!/mcp/i.test(part)) continue;
    if (part.length > left) return "server";
    left -= part.length;
    const { doc, roots } = parseYaml(file, part);
    if (roots.length === 0) return "server";
    if (extractKubernetes(kubeObjects(doc, roots)).length > 0) return "server";
  }
  return around ? "around" : undefined;
}

export const KUBE_HINT = /^kind:[ \t]*["']?[A-Z]/m;
const WORKLOAD = /^(?:Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob)$/;
/** Published images that are a database and nothing else. */
const DATABASE = /^(?:postgres(?:ql)?|pgvector|timescaledb|mysql|mariadb|redis|valkey|memcached|mongo(?:db)?)(?::|$)/i;
const MAX_SERVERS = 2000;
/** Hostile files can put thousands of doors before every server, or thousands of settings into each. */
const MAX_DOORS = 50;
const MAX_FILLED = 200_000;

/** The MCP servers that a set of manifests starts, with the services, roles and settings around them. */
export function extractKubernetes(objects: KubeObject[]): ServerDecl[] {
  const all: Named[] = objects.map((o) => {
    const meta = get(o.node, "metadata");
    return { ...o, kind: str(get(o.node, "kind")) ?? "", name: str(get(meta, "name")) ?? "", namespace: str(get(meta, "namespace")) ?? "" };
  });
  const world = new World(all);
  return all
    .filter((o) => WORKLOAD.test(o.kind))
    // `helm test` starts it, and it is gone when it is done.
    .filter((o) => !/\btest\b/.test(pairs(get(get(o.node, "metadata"), "annotations")).get("helm.sh/hook") ?? ""))
    .flatMap((o) => {
      const pod = podOf(o);
      // An MCP project's folders also hold clusters to test it on, so the name has to say which one is the server.
      return pod ? containersOf(pod.spec).filter((c) => namesMcp(o, c)).map((container) => ({ owner: o, pod, container })) : [];
    })
    .slice(0, MAX_SERVERS)
    .map(({ owner, pod, container }) => server(owner, pod, container, world));
}

interface Pod {
  labels: Map<string, string>;
  spec: TNode;
}

function podOf(o: Named): Pod | undefined {
  const spec = get(o.node, "spec");
  const template = o.kind === "Pod" ? o.node : get(o.kind === "CronJob" ? get(get(spec, "jobTemplate"), "spec") : spec, "template");
  const podSpec = get(template, "spec");
  return podSpec ? { labels: pairs(get(get(template, "metadata"), "labels")), spec: podSpec } : undefined;
}

function containersOf(spec: TNode): TNode[] {
  return items(get(spec, "containers"));
}

function pairs(node: TNode | undefined): Map<string, string> {
  return new Map(props(node).map((p) => [p.key, str(p.value) ?? ""]));
}

function words(node: TNode | undefined, doc: TextDoc): Arg[] {
  return items(node).flatMap((n) => (str(n) === undefined ? [] : [{ value: str(n) as string, loc: locOf(doc, n) }]));
}

function namesMcp(o: Named, container: TNode): boolean {
  // `notes-mcp` that is used under the name `public` is still what it was.
  const real = (text: string): string => (o.alias ? text.replace(new RegExp(`(?<![A-Za-z\\d])${o.alias.name.replace(/[^A-Za-z\d]/g, "\\$&")}(?![A-Za-z\\d])`, "g"), () => o.alias?.of ?? "") : text);
  const name = real(str(get(container, "name")) ?? "");
  // The image's own name, not the registry or the organization in front of it.
  const image = real(str(get(container, "image")) ?? "").replace(/@.*$/, "").replace(/^.*\/(?=[^/]*$)/, "");
  const line = [...items(get(container, "command")), ...items(get(container, "args"))].map(str).join(" ");
  // The database of an MCP server is often called `mcp-postgres`.
  if (/mcp/i.test(image)) return true;
  if (DATABASE.test(image) && !/mcp/i.test(line)) return false;
  if (/mcp/i.test(name)) return true;
  if (INFRASTRUCTURE.test(image) || INFRASTRUCTURE.test(name)) return false;
  return /(?:^|[^a-z])mcp|mcp(?:[^a-z]|$)/i.test(`${real(o.name)} ${line}`) || items(get(container, "env")).some((e) => MCP_VARIABLE.test(str(get(e, "name")) ?? ""));
}

function server(owner: Named, pod: Pod, container: TNode, world: World): ServerDecl {
  const { doc } = owner;
  const name = str(get(container, "name")) ?? owner.name;
  const s = newServer(name, "kubernetes", locOf(doc, container));
  s.container = true;
  readEnvironment(s, owner, container, world);
  // Such as the header of a probe.
  const elsewhere = credentialsBelow(doc, container, READ_ELSEWHERE);
  setAside(s, "kubernetes", elsewhere, elsewhere);
  const image = get(container, "image");
  if (str(image) !== undefined) s.args.push({ value: str(image) as string, loc: locOf(doc, image as TNode) });
  const command = words(get(container, "command"), doc);
  const args = words(get(container, "args"), doc);
  // Without a command, the program is the image's own, and `args` may start with an option.
  if (command.length === 0 && args[0]?.value.startsWith("-")) command.push({ value: name, loc: args[0].loc });
  applyCommand(s, [...command, ...args]);
  s.container = true;
  // A template may set a token there, under a condition that is not known.
  const next = containersOf(pod.spec).find((c) => c.offset > container.offset)?.offset ?? owner.end;
  if (hasGap(owner, container.offset, next)) s.unseenSettings ??= "a part of the chart that is decided at install time";

  const at = (node: TNode): Loc => locOf(doc, node);
  const isTrue = (node: TNode | undefined): node is TNode => node !== undefined && bool(node) === true;
  const hostNetwork = get(pod.spec, "hostNetwork");
  if (isTrue(hostNetwork)) s.hostNetwork = at(hostNetwork);
  for (const key of ["hostPID", "hostIPC"]) {
    const node = get(pod.spec, key);
    if (isTrue(node)) s.isolationOff.push({ value: `${key}: true`, loc: at(node) });
  }
  const security = get(container, "securityContext");
  const privileged = get(security, "privileged");
  if (isTrue(privileged)) s.isolationOff.push({ value: "privileged: true", loc: at(privileged) });
  for (const cap of words(get(get(security, "capabilities"), "add"), doc)) if (/^(?:ALL|(?:CAP_)?SYS_ADMIN)$/i.test(cap.value)) s.isolationOff.push({ value: `capabilities.add: ${cap.value}`, loc: cap.loc });
  for (const context of [get(pod.spec, "securityContext"), security]) {
    const type = get(get(context, "seccompProfile"), "type");
    if (type && str(type) === "Unconfined") s.isolationOff.push({ value: "seccompProfile: Unconfined", loc: at(type) });
  }
  append(s.mounts, hostFolders(doc, pod.spec, container));

  for (const p of items(get(container, "ports"))) {
    const host = str(get(p, "hostPort"));
    if (host !== undefined && host !== "0") s.publishes.push({ address: str(get(p, "hostIP")), spec: `hostPort ${host}`, loc: at(p) });
  }
  append(s.publishes, world.doors(owner, pod, container));
  const rights = world.rightsOf(owner, str(get(pod.spec, "serviceAccountName", "serviceAccount")) ?? "default");
  s.clusterAdmin = rights.everything;
  s.clusterSecrets = rights.secrets;
  s.clusterDetour = rights.detour;
  s.dev = doc.file.split("/").slice(0, -1).some((part) => /^(?:tests?|testdata|testing|e2e|fixtures?|evals?|dev|local)$/i.test(part));
  return s;
}

function hasGap(o: KubeObject, from: number, to: number): boolean {
  return o.doc.gaps?.some((g) => g >= from && g <= to) ?? false;
}

function hostFolders(doc: TextDoc, spec: TNode, container: TNode): Mount[] {
  const readOnly = new Map(items(get(container, "volumeMounts")).map((m) => [str(get(m, "name")), bool(get(m, "readOnly")) === true]));
  return items(get(spec, "volumes")).flatMap((v) => {
    const path = get(get(v, "hostPath"), "path");
    const name = str(get(v, "name"));
    return path && str(path) !== undefined && readOnly.has(name) ? [{ source: str(path) as string, readOnly: readOnly.get(name) === true, loc: locOf(doc, path) }] : [];
  });
}

const READ_ELSEWHERE: ReadonlySet<string> = new Set(["env", "envFrom", "command", "args"]);

function readEnvironment(s: ServerDecl, owner: Named, container: TNode, world: World): void {
  const found = new Map<string, Setting>();
  const all: Setting[] = [];
  const put = (name: string, x: Setting): void => {
    found.set(name, x);
    all.push(x);
  };
  for (const from of items(get(container, "envFrom"))) {
    const prefix = str(get(from, "prefix")) ?? "";
    const ref = get(from, "configMapRef") ?? get(from, "secretRef");
    const data = world.all(owner, get(from, "configMapRef") ? "ConfigMap" : "Secret", str(get(ref, "name")) ?? "");
    if (data) append(all, world.hidden(owner, get(from, "configMapRef") ? "ConfigMap" : "Secret", str(get(ref, "name")) ?? ""));
    if (data) for (const x of data.values()) put(prefix + x.name, prefix ? makeSetting(prefix + x.name, x.value, "env", x.loc) : x);
    if (!data || world.isPartial(owner, get(from, "configMapRef") ? "ConfigMap" : "Secret", str(get(ref, "name")) ?? "")) s.unseenSettings = get(from, "configMapRef") ? "a ConfigMap" : "a Secret";
  }
  for (const e of items(get(container, "env"))) {
    const name = str(get(e, "name"));
    if (name === undefined) continue;
    const loc = locOf(owner.doc, e);
    const from = get(e, "valueFrom");
    const ref = get(from, "configMapKeyRef") ?? get(from, "secretKeyRef");
    const known = ref ? world.data(owner, get(from, "configMapKeyRef") ? "ConfigMap" : "Secret", str(get(ref, "name")) ?? "")?.get(str(get(ref, "key")) ?? "") : undefined;
    if (known) put(name, makeSetting(name, known.value, "env", known.loc));
    // It is set, to something that is kept elsewhere.
    else if (from) put(name, makeSetting(name, `\${${name}}`, "env", loc));
    else put(name, makeSetting(name, str(get(e, "value")) ?? "", "env", locOf(owner.doc, get(e, "value") ?? e)));
  }
  append(s.settings, [...found.values()]);
  setAside(s, "kubernetes", replaced(all, found), all);
}

const SIGN_IN_NOTE = /(?:^|[./-])(?:auth-url|auth-signin|auth-type|auth-tls-secret|auth-secret|authenticate|oauth2?|oidc|iap|auth-idp-cognito|auth-idp-oidc)(?:$|[./-])/i;
/** A Traefik middleware may also only redirect or compress. */
const SIGN_IN_MIDDLEWARE = /auth|oidc|sso|login|forward-?auth|authelia|authentik/i;
const INTERNAL_NOTE = /(?:^|[./-])(?:internal|scheme|load-balancer-type|load-balancer-internal)$|internal-load-balancer$|lb-internal$/i;

/** Everything around the containers. */
class World {
  private readonly byName = new Map<string, Named>();
  private readonly services = new Map<string, Door[]>();
  private readonly rights = new Map<string, Rights>();
  private filled = 0;
  private readonly routes = new Map<string, { route: Named; signIn: boolean; internal: boolean }[]>();
  private readonly known = new Map<string, Allowed>();
  private readonly roles: Role[];
  private readonly roleNames: Map<string, Role>;
  private compared = 0;
  /** Who is given a role for the whole cluster: an account by name, every account, or all accounts of a namespace. */
  private readonly holders = new Map<string, Holder[]>();
  private readonly forAll: Holder[] = [];
  private readonly forNamespace = new Map<string, Holder[]>();
  private readonly read = new Map<Named, Map<string, Setting>>();
  private readonly over = new Map<Named, Setting[]>();

  constructor(all: Named[]) {
    for (const o of all) {
      // Cluster roles belong to no namespace, whatever is written there.
      this.byName.set(`${o.kind}/${o.kind === "ClusterRole" ? "" : o.namespace}/${o.name}`, o);
      if (o.kind === "Service") {
        const selector = [...pairs(get(get(o.node, "spec"), "selector"))];
        if (selector.length > 0) push(this.services, selector[0].join("="), { ...o, selector, ...outside(o) });
      } else if (/^(?:Ingress|HTTPRoute|IngressRoute|Route|VirtualService)$/.test(o.kind)) {
        const notes = pairs(get(get(o.node, "metadata"), "annotations"));
        const route = { route: o, signIn: [...notes].some(([k, v]) => (SIGN_IN_NOTE.test(k) ? !/^(?:none|false|)$/i.test(v) : /middlewares?$/i.test(k) && SIGN_IN_MIDDLEWARE.test(v))) || signsInWith(o.node), internal: isInternal(notes) };
        for (const name of backends(o.node)) push(this.routes, `${o.namespace}/${name}`, route);
      }
    }
    this.roles = all.flatMap((o) => (o.kind === "ClusterRole" && this.find(o.kind, "", o.name) === o ? [roleOf(o)] : []));
    this.roles.push(...BUILT_IN.filter((r) => !this.find("ClusterRole", "", r.name)));
    this.roleNames = new Map(this.roles.map((r) => [r.name, r]));
    for (const binding of all.filter((o) => o.kind === "ClusterRoleBinding")) {
      for (const x of items(get(binding.node, "subjects"))) {
        const who = str(get(x, "name")) ?? "";
        const holder = { binding, namespace: str(get(x, "namespace")) ?? "" };
        if (str(get(x, "kind")) === "ServiceAccount") push(this.holders, who, holder);
        else if (str(get(x, "kind")) !== "Group") continue;
        else if (/^system:(?:serviceaccounts|authenticated)$/.test(who)) this.forAll.push(holder);
        else if (/^system:serviceaccounts:./.test(who)) push(this.forNamespace, who.slice(23), holder);
      }
    }
  }

  /** Two manifests without a namespace, or one with and one without, may well meet. */
  private find(kind: string, namespace: string, name: string): Named | undefined {
    return this.byName.get(`${kind}/${namespace}/${name}`) ?? (namespace === "" ? undefined : this.byName.get(`${kind}//${name}`));
  }

  /** Everything in a config map or secret, unless there is too much of it. */
  all(owner: Named, kind: "ConfigMap" | "Secret", name: string): Map<string, Setting> | undefined {
    const data = this.data(owner, kind, name);
    this.filled += (data?.size ?? 0) + this.hidden(owner, kind, name).length;
    return this.filled > MAX_FILLED ? undefined : data;
  }

  /** What `stringData` or a second line of the same name takes the place of. */
  hidden(owner: Named, kind: "ConfigMap" | "Secret", name: string): Setting[] {
    const o = this.find(kind, owner.namespace, name);
    return (o && this.over.get(o)) ?? [];
  }

  /** A template left something out of it that is not known here. */
  isPartial(owner: Named, kind: "ConfigMap" | "Secret", name: string): boolean {
    const o = this.find(kind, owner.namespace, name);
    return o !== undefined && hasGap(o, o.node.offset, o.end);
  }

  data(owner: Named, kind: "ConfigMap" | "Secret", name: string): Map<string, Setting> | undefined {
    const o = this.find(kind, owner.namespace, name);
    if (!o) return undefined;
    let known = this.read.get(o);
    if (!known) {
      const all: Setting[] = [];
      for (const p of props(get(o.node, "data"))) {
        const value = str(p.value) ?? "";
        all.push(makeSetting(p.key, kind === "Secret" ? decode(p.key, value) : value, "env", locAt(o.doc, p.offset, p.value.path)));
      }
      for (const p of props(get(o.node, "stringData"))) all.push(makeSetting(p.key, str(p.value), "env", locAt(o.doc, p.offset, p.value.path)));
      known = new Map(all.map((x) => [x.name, x]));
      this.over.set(o, replaced(all, known));
      this.read.set(o, known);
    }
    return known;
  }

  /** The ways in from outside the pod. An address is only set where not everyone can use it. */
  doors(owner: Named, pod: Pod, container: TNode): Publish[] {
    const out: Publish[] = [];
    let near: Publish | undefined;
    const containers = containersOf(pod.spec).length;
    for (const label of pod.labels) {
      for (const o of this.services.get(label.join("=")) ?? []) {
        if (out.length >= MAX_DOORS) return out;
        if (o.namespace !== "" && owner.namespace !== "" && o.namespace !== owner.namespace) continue;
        if (!o.selector.every(([k, v]) => pod.labels.get(k) === v)) continue;
        const ports = items(get(get(o.node, "spec"), "ports"));
        if (ports.length > 0 && !ports.some((p) => leadsTo(p, container, containers))) continue;
        if (o.open) out.push(o.publish);
        else near ??= o.publish;
        for (const { route, signIn, internal } of this.routes.get(`${o.namespace}/${o.name}`) ?? []) {
          if (out.length >= MAX_DOORS) break;
          // A proxy that signs people in stands in front of the server.
          if (!signIn) out.push({ address: internal ? "limited" : undefined, spec: `${route.kind} ${route.name}`, loc: locOf(route.doc, get(route.node, "spec") ?? route.node) });
        }
      }
    }
    return near ? [...out, near] : out;
  }

  /** What the account it runs as is allowed in the whole cluster. */
  rightsOf(owner: Named, account: string): Rights {
    const key = `${owner.namespace}/${account}`;
    let found = this.rights.get(key);
    if (!found) this.rights.set(key, (found = this.findRights(owner, account)));
    return found;
  }

  private findRights(owner: Named, account: string): Rights {
    const out: Rights = {};
    const { namespace } = owner;
    const mine = [...(this.holders.get(account) ?? []).filter((h) => h.namespace === "" || namespace === "" || h.namespace === namespace), ...this.forAll, ...(this.forNamespace.get(namespace) ?? [])];
    for (const { binding: o } of mine) {
      const ref = get(o.node, "roleRef");
      const name = str(get(ref, "name")) ?? "";
      const { everything, secrets, detour } = this.allowed(str(get(ref, "kind")) ?? "", name);
      const loc = locOf(o.doc, ref ?? o.node);
      const by = `${o.kind} ${o.name} to ${name}`;
      if (everything) return { everything: { value: name === "cluster-admin" ? by : `${by}, which allows everything`, loc } };
      if (secrets) out.secrets ??= { value: `${by}, which can read all Secrets${from(secrets.role)}`, loc };
      if (detour && (!out.detour || (detour.short && !out.detour.short))) out.detour = { value: `${by}, which can ${detour.can}${from(detour.role)}`, loc, short: detour.short };
    }
    return out;
  }

  private allowed(kind: string, name: string): Allowed {
    const key = `${kind}/${name}`;
    let found = this.known.get(key);
    if (!found) {
      if (name === "cluster-admin") found = { everything: true };
      else if (kind === "ClusterRole") found = this.together(this.roleNames.get(name));
      else found = allowedBy(items(get(this.find(kind, "", name)?.node, "rules")));
      this.known.set(key, found);
    }
    return found;
  }

  /** What a role allows. The cluster fills in the rules of one that is put together from others, whatever is written there. */
  private together(role: Role | undefined): Allowed {
    if (!role?.picks) return role?.allows() ?? {};
    const out: Allowed = {};
    const seen = new Set([role]);
    // Roles that are added on the way are gone through as well.
    for (const { picks, name } of seen) {
      if (!picks) continue;
      for (const other of this.roles) {
        if ((this.compared += seen.has(other) ? 1 : picks.length + 1) > MAX_COMPARED) throw new Error(`more cluster roles are put together from others than are followed, such as ${name.slice(0, 100)}`);
        if (seen.has(other) || !picks.some((p) => p(other.labels))) continue;
        seen.add(other);
        if (other.picks) continue;
        const { everything, secrets, detour } = other.allows();
        const by = other.builtIn ? undefined : other.name;
        out.everything ||= everything;
        if (secrets) out.secrets ??= { role: by };
        if (detour && (!out.detour || DETOURS.indexOf(detour.kind) < DETOURS.indexOf(out.detour.kind))) out.detour = { ...detour, role: by };
      }
    }
    return out;
  }
}

/** How often roles are compared with what others are put together from. */
const MAX_COMPARED = 5_000_000;

const from = (role: string | undefined): string => (role === undefined ? "" : ` through ClusterRole ${role}`);

/** What a role gives away, and the role that does where it is put together from others. */
interface Allowed {
  everything?: boolean | undefined;
  secrets?: { role?: string | undefined };
  detour?: { can: string; short: boolean; kind: Detour; role?: string | undefined };
}

function allowedBy(rules: TNode[]): Allowed {
  // A rule counts for the first thing it gives away, since that is what has to be taken out of it.
  const others = rules.filter((r) => !readsSecrets(r));
  const detour = DETOURS.find((d) => others.some((r) => d.by.some(([group, resources, verbs]) => allows(r, group, resources, verbs))));
  return {
    everything: rules.some((r) => ["verbs", "resources", "apiGroups"].every((k) => has(r, k, "*"))),
    ...(others.length < rules.length ? { secrets: {} } : {}),
    ...(detour ? { detour: { can: detour.can, short: detour.short, kind: detour } } : {})
  };
}

type Labels = Map<string, string>;

interface Role {
  name: string;
  labels: Labels;
  allows: () => Allowed;
  /** For a role that is put together from the ones with certain labels. */
  picks?: ((labels: Labels) => boolean)[];
  builtIn?: boolean;
}

function roleOf(o: Named): Role {
  const sum = get(o.node, "aggregationRule");
  let own: Allowed | undefined;
  return {
    name: o.name,
    labels: pairs(get(get(o.node, "metadata"), "labels")),
    allows: () => (own ??= allowedBy(items(get(o.node, "rules")))),
    ...(sum ? { picks: items(get(sum, "clusterRoleSelectors")).map(selectorOf) } : {})
  };
}

/** A label selector. One that Kubernetes would not take selects nothing. */
function selectorOf(node: TNode): (labels: Labels) => boolean {
  const tests = [...pairs(get(node, "matchLabels"))].map(([k, v]) => (labels: Labels): boolean => labels.get(k) === v);
  for (const e of items(get(node, "matchExpressions"))) {
    const key = str(get(e, "key")) ?? "";
    const operator = str(get(e, "operator"));
    const values = new Set(items(get(e, "values")).map(str));
    const valid = operator === "In" || operator === "NotIn" ? values.size > 0 : (operator === "Exists" || operator === "DoesNotExist") && values.size === 0;
    if (!valid) return () => false;
    const listed = (labels: Labels): boolean => labels.has(key) && (operator === "Exists" || operator === "DoesNotExist" || values.has(labels.get(key)));
    tests.push(operator === "In" || operator === "Exists" ? listed : (labels) => !listed(labels));
  }
  return (labels) => tests.every((t) => t(labels));
}

/** The roles that Kubernetes comes with, as far as they matter here: `view` is a part of `edit`, and that is a part of `admin`. */
const BUILT_IN: Role[] = [
  { name: "view", part: "edit", sum: "view", allows: {} },
  { name: "edit", part: "admin", sum: "edit", allows: {} },
  { name: "admin", sum: "admin", allows: {} },
  { name: "system:aggregate-to-edit", part: "edit", allows: { secrets: {} } },
  { name: "cluster-admin", allows: { everything: true } }
].map(({ name, part, sum, allows }: { name: string; part?: string; sum?: string; allows: Allowed }) => {
  const to = "rbac.authorization.k8s.io/aggregate-to-";
  return {
    name,
    labels: new Map([["kubernetes.io/bootstrapping", "rbac-defaults"], ...(part ? [[`${to}${part}`, "true"] as [string, string]] : [])]),
    allows: () => allows,
    ...(sum ? { picks: [(labels: Labels) => labels.get(`${to}${sum}`) === "true"] } : {}),
    builtIn: true
  };
});

interface Detour {
  can: string;
  /** It leads straight to the rights of any account. */
  short: boolean;
  by: [group: string, resources: string[], verbs: string[]][];
}

/** From the risks of privilege escalation in the Kubernetes documentation on RBAC, those that get furthest first. */
const DETOURS: Detour[] = [
  { can: "give roles more rights than it has", short: true, by: [["rbac.authorization.k8s.io", ["roles", "clusterroles"], ["escalate"]]] },
  { can: "bind any role", short: true, by: [["rbac.authorization.k8s.io", ["roles", "clusterroles"], ["bind"]]] },
  { can: "act as other users or accounts", short: true, by: [["", ["users", "groups", "serviceaccounts"], ["impersonate"]]] },
  { can: "issue tokens for every service account", short: true, by: [["", ["serviceaccounts/token"], ["create"]]] },
  { can: "run commands through every node", short: true, by: [["", ["nodes/proxy"], ["get", "create"]]] },
  {
    can: "start workloads in every namespace",
    short: false,
    by: [
      ["", ["pods", "replicationcontrollers"], ["create", "update", "patch"]],
      ["apps", ["deployments", "statefulsets", "daemonsets", "replicasets"], ["create", "update", "patch"]],
      ["batch", ["jobs", "cronjobs"], ["create", "update", "patch"]]
    ]
  },
  { can: "run commands in every pod", short: false, by: [["", ["pods/exec", "pods/attach"], ["create", "get"]]] }
];

interface Holder {
  binding: Named;
  namespace: string;
}

interface Rights {
  everything?: Arg;
  secrets?: Arg;
  detour?: Arg & { short: boolean };
}

const has = (rule: TNode, key: string, ...any: string[]): boolean => items(get(rule, key)).some((x) => any.includes(str(x) ?? ""));

/** Whether a rule of a role allows this for every object of a kind, and not only for some that it names. */
function allows(rule: TNode, group: string, resources: string[], verbs: string[]): boolean {
  return has(rule, "apiGroups", group, "*") && has(rule, "verbs", ...verbs, "*") && has(rule, "resources", "*", ...resources, ...resources.flatMap((r) => (r.includes("/") ? [r.replace(/^.*\//, "*/")] : []))) && items(get(rule, "resourceNames")).length === 0;
}

const readsSecrets = (rule: TNode): boolean => allows(rule, "", ["secrets"], ["get", "list", "watch"]);

interface Door extends Named {
  selector: [string, string][];
  open: boolean;
  publish: Publish;
}

/** Whether a service opens a way in from outside the cluster. */
function outside(o: Named): { open: boolean; publish: Publish } {
  const spec = get(o.node, "spec");
  const type = str(get(spec, "type")) ?? "ClusterIP";
  const loc = locOf(o.doc, get(spec, "type", "externalIPs") ?? o.node);
  const at = `Service ${o.name} (${type})`;
  if (type !== "LoadBalancer" && type !== "NodePort" && items(get(spec, "externalIPs")).length === 0) return { open: false, publish: { address: "cluster", spec: `${at}, open to the whole cluster`, loc } };
  const ranges = items(get(spec, "loadBalancerSourceRanges")).map(str);
  const limited = isInternal(pairs(get(get(o.node, "metadata"), "annotations"))) || (ranges.length > 0 && !ranges.some((x) => /^(?:0\.0\.0\.0|::)\/0$/.test(x ?? "")));
  return { open: true, publish: { address: limited && type === "LoadBalancer" ? "limited" : undefined, spec: at, loc } };
}

function push<T>(map: Map<string, T[]>, key: string, value: T): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

function isInternal(notes: Map<string, string>): boolean {
  // `whitelist-source-range: 10.0.0.0/8`
  if ([...notes].some(([k, v]) => /(?:whitelist|allowlist)-source-range$|inbound-cidrs$/i.test(k) && v !== "" && !/(?:0\.0\.0\.0|::)\/0/.test(v))) return true;
  return [...notes].some(([k, v]) => INTERNAL_NOTE.test(k) && /^(?:true|internal|yes|1|0\.0\.0\.0\/0)$/i.test(v));
}

/** With several containers in a pod, a service that names a port belongs to the one that has it. */
function leadsTo(port: TNode, container: TNode, containers: number): boolean {
  if (containers < 2) return true;
  const target = str(get(port, "targetPort")) ?? str(get(port, "port"));
  const own = items(get(container, "ports"));
  return own.length === 0 || own.some((p) => str(get(p, "containerPort")) === target || str(get(p, "name")) === target);
}

/** The services that an ingress or route sends requests to. */
function backends(node: TNode): Set<string> {
  const out = new Set<string>();
  const visit = (n: TNode, key: string): void => {
    if (n.kind === "array") for (const x of n.items) visit(x, key);
    else if (n.kind === "object") {
      if (/^(?:service|backendRefs|services|to|destination)$/.test(key)) {
        const name = str(get(n, "name", "host"));
        if (name !== undefined) out.add(name.replace(/\..*$/, ""));
      }
      const old = key === "backend" ? str(get(n, "serviceName")) : undefined;
      if (old !== undefined) out.add(old);
      for (const p of n.props) visit(p.value, p.key);
    }
  };
  const spec = get(node, "spec");
  if (spec) visit(spec, "");
  return out;
}

/** `middlewares: [{ name: basic-auth }]` of a Traefik route. */
function signsInWith(node: TNode): boolean {
  if (node.kind === "array") return node.items.some(signsInWith);
  return node.kind === "object" && node.props.some((p) => (p.key === "middlewares" && items(p.value).some((m) => SIGN_IN_MIDDLEWARE.test(str(get(m, "name")) ?? ""))) || signsInWith(p.value));
}

function decode(key: string, value: string): string {
  const text = Buffer.from(value, "base64").toString("utf8");
  // What is no text is a binary key, or something to be filled in. Either way it is set.
  return /[\u0000-\u0008\ufffd]/.test(text) || (text === "" && value !== "") ? `\${${key}}` : text.trim();
}
