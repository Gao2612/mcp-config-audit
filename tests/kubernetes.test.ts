import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { audit } from "../src/audit.js";
import { auditFiles, checks, project } from "./helpers.js";

type Json = Record<string, unknown>;
const pod = (container: Json = {}, spec: Json = {}): Json => ({
  apiVersion: "apps/v1",
  kind: "Deployment",
  metadata: { name: "notes" },
  spec: { template: { metadata: { labels: { app: "notes", tier: "web" } }, spec: { ...spec, containers: [{ name: "server", image: "registry.example/acme/notes-mcp:1.2.0", ...container }] } } }
});
const service = (spec: Json = {}, annotations: Json = {}): Json => ({ apiVersion: "v1", kind: "Service", metadata: { name: "notes", annotations }, spec: { selector: { app: "notes" }, ports: [{ port: 80, targetPort: 8000 }], ...spec } });
const ingress = (annotations: Json = {}): Json => ({
  apiVersion: "networking.k8s.io/v1",
  kind: "Ingress",
  metadata: { name: "front", annotations },
  spec: { rules: [{ http: { paths: [{ path: "/", backend: { service: { name: "notes", port: { number: 80 } } } }] } }] }
});
const token = { env: [{ name: "MCP_AUTH_TOKEN", valueFrom: { secretKeyRef: { name: "notes", key: "token" } } }] };
// JSON is YAML, and the first two keys on lines of their own are what a manifest looks like.
const yaml = (...objects: Json[]) => objects.map(({ apiVersion, kind, ...rest }) => `apiVersion: ${String(apiVersion)}\nkind: ${String(kind)}\n${Object.entries(rest).map(([k, v]) => `${k}: ${JSON.stringify(v)}`).join("\n")}\n`).join("---\n");
const at = (...objects: Json[]) => checks(auditFiles({ "deploy/all.yaml": yaml(...objects) }));
const OPEN = ["no-auth-exposed:high", "service-open:medium"];

test("kubernetes: a server that is open to the outside without a sign-in is reported", () => {
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer" })), OPEN);
  assert.deepEqual(at(pod(), service({ type: "NodePort" })), OPEN);
  assert.deepEqual(at(pod(), service({ externalIPs: ["203.0.113.7"] })), OPEN);
  assert.deepEqual(at(pod(), service(), ingress()), OPEN);
  assert.deepEqual(at(pod(), service(), { apiVersion: "gateway.networking.k8s.io/v1", kind: "HTTPRoute", metadata: { name: "r" }, spec: { rules: [{ backendRefs: [{ name: "notes", port: 80 }] }] } }), OPEN);
  assert.deepEqual(at(pod({ ports: [{ containerPort: 8000, hostPort: 8000 }] })), OPEN);
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer", loadBalancerSourceRanges: ["0.0.0.0/0"] })), OPEN);
  // An empty token is none, and neither is one for somewhere else.
  assert.deepEqual(at(pod({ env: [{ name: "MCP_AUTH_TOKEN", value: "" }] }), service({ type: "LoadBalancer" })), OPEN);
  assert.deepEqual(at(pod({ env: [{ name: "GITHUB_HTTP_AUTH_TOKEN", valueFrom: { secretKeyRef: { name: "x", key: "y" } } }] }), service({ type: "LoadBalancer" })), OPEN);
  // The files of one folder belong together, and the finding points at the door.
  const r = auditFiles({ "k8s/server.yaml": yaml(pod()), "k8s/service.yaml": yaml(service({ type: "LoadBalancer" })) });
  assert.deepEqual(r.findings.map((f) => [f.check, f.file, f.line, f.server, f.evidence]), [
    ["no-auth-exposed", "k8s/service.yaml", 4, "server", "Service notes (LoadBalancer)"],
    ["service-open", "k8s/service.yaml", 4, "server", "Service notes (LoadBalancer)"]
  ]);
  assert.equal(r.summary.grade, "C");
  // Every kind of workload, and lists of them.
  const inner = (pod() as { spec: { template: Json } }).spec.template;
  for (const kind of ["StatefulSet", "DaemonSet", "ReplicaSet"]) assert.deepEqual(at({ ...pod(), kind }, service({ type: "NodePort" })), OPEN, kind);
  assert.deepEqual(at({ apiVersion: "v1", kind: "Pod", metadata: { name: "n", ...(inner.metadata as Json) }, spec: inner.spec }, service({ type: "NodePort" })), OPEN);
  assert.deepEqual(at({ apiVersion: "v1", kind: "List", items: [pod(), service({ type: "NodePort" })] }), OPEN);
});

test("kubernetes: servers with a sign-in, or only for the cluster, are not called open", () => {
  assert.deepEqual(at(pod()), []);
  assert.deepEqual(at(pod(token), service()), []);
  assert.deepEqual(at(pod(), service()), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(token), service({ type: "LoadBalancer" })), ["service-open:medium"]);
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer", loadBalancerSourceRanges: ["10.0.0.0/8"] })), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer" }, { "networking.gke.io/load-balancer-type": "Internal" })), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer" }, { "service.beta.kubernetes.io/aws-load-balancer-scheme": "internal" })), ["no-auth-network:low"]);
  // The proxy in front signs people in.
  assert.deepEqual(at(pod(), service(), ingress({ "nginx.ingress.kubernetes.io/auth-url": "https://login.example/verify" })), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(), service(), ingress({ "nginx.ingress.kubernetes.io/auth-type": "none" })), OPEN);
  const traefik = "traefik.ingress.kubernetes.io/router.middlewares";
  assert.deepEqual(at(pod(), service(), ingress({ [traefik]: "tools-basic-auth@kubernetescrd" })), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(), service(), ingress({ [traefik]: "tools-redirect-https@kubernetescrd" })), OPEN);
  const route = (name: string): Json => ({ apiVersion: "traefik.io/v1alpha1", kind: "IngressRoute", metadata: { name: "r" }, spec: { routes: [{ middlewares: [{ name }], services: [{ name: "notes", port: 80 }] }] } });
  assert.deepEqual(at(pod(), service(), route("sso")), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(), service(), route("compress")), OPEN);
  const range = "nginx.ingress.kubernetes.io/whitelist-source-range";
  assert.deepEqual(at(pod(), service(), ingress({ [range]: "10.0.0.0/8" })), ["no-auth-network:low"]);
  assert.deepEqual(at(pod(), service(), ingress({ [range]: "0.0.0.0/0" })), OPEN);
  // Doors of something else.
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer", selector: { app: "web" } })), []);
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer", selector: { app: "notes", tier: "db" } })), []);
  assert.deepEqual(checks(auditFiles({ "a/server.yaml": yaml(pod()), "b/service.yaml": yaml(service({ type: "LoadBalancer" })) })), []);
  const other = { ...pod({ image: "acme/web:1" }) };
  assert.equal(auditFiles({ "all.yaml": yaml(other, service({ type: "LoadBalancer" })) }).summary.files, 0);
  // `mcp` in the organization's name says nothing about the image, and a database next to the server is not one.
  assert.equal(auditFiles({ "all.yaml": yaml(pod({ image: "ghcr.io/mcp-team/web:1" })) }).summary.files, 0);
  assert.equal(auditFiles({ "all.yaml": yaml(pod({ image: "postgres:16", name: "db" })) }).summary.files, 0);
  // It is still a database when it is called after the server.
  const lb = service({ type: "LoadBalancer" });
  for (const image of ["postgres:16", "docker.io/library/redis:7", "pgvector/pgvector:pg17"]) assert.deepEqual(at(pod({ image, name: "mcp-db" }), lb), [], image);
  assert.deepEqual(at(pod({ image: "acme/postgres-mcp:1", name: "db" }), lb), OPEN);
  assert.deepEqual(at(pod({ image: "redis:7", name: "mcp-db", command: ["redis-mcp-server"] }), lb), OPEN);
  assert.deepEqual(at(pod({ image: "nginx:1", name: "mcp-proxy" }), lb), OPEN);
  // A sidecar's port is not the server's.
  const two = pod({ ports: [{ containerPort: 8000 }] });
  const spec = (two as { spec: { template: { spec: { containers: Json[] } } } }).spec.template.spec;
  spec.containers.push({ name: "metrics", image: "acme/metrics:1", ports: [{ containerPort: 9090 }] });
  assert.deepEqual(at(two, service({ type: "LoadBalancer", ports: [{ port: 80, targetPort: 9090 }] })), []);
  assert.deepEqual(at(two, service({ type: "LoadBalancer", ports: [{ port: 80, targetPort: 8000 }] })), OPEN);
});

test("kubernetes: rights over the node and the cluster are reported", () => {
  assert.deepEqual(at(pod({ securityContext: { privileged: true } })), ["isolation-off:high"]);
  assert.deepEqual(at(pod({ securityContext: { capabilities: { add: ["SYS_ADMIN"] } } })), ["isolation-off:high"]);
  assert.deepEqual(at(pod({}, { hostPID: true })), ["isolation-off:high"]);
  assert.deepEqual(at(pod({ args: ["--host", "0.0.0.0"] }, { hostNetwork: true })), ["bind-all:high", "host-network:medium", "no-auth-exposed:high"]);
  const mount = (path: string, name = "v") => pod({ volumeMounts: [{ name, mountPath: "/x" }] }, { volumes: [{ name: "v", hostPath: { path } }] });
  assert.deepEqual(at(mount("/var/run/docker.sock")), ["docker-socket:high"]);
  assert.deepEqual(at(mount("/")), ["fs-root:high"]);
  // Only what the server itself mounts.
  assert.deepEqual(at(mount("/", "other")), []);
  assert.deepEqual(at(pod({ securityContext: { privileged: false, capabilities: { drop: ["ALL"], add: ["NET_BIND_SERVICE"] } } }, { hostNetwork: false })), []);

  const bind = (role: string, account = "notes", kind = "ClusterRoleBinding"): Json => ({ apiVersion: "rbac.authorization.k8s.io/v1", kind, metadata: { name: "b" }, roleRef: { kind: "ClusterRole", name: role }, subjects: [{ kind: "ServiceAccount", name: account, namespace: "tools" }] });
  const role = (rules: Json[]): Json => ({ apiVersion: "rbac.authorization.k8s.io/v1", kind: "ClusterRole", metadata: { name: "all" }, rules });
  const run = pod({}, { serviceAccountName: "notes" });
  const every = [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }];
  assert.deepEqual(at(run, bind("cluster-admin")), ["cluster-admin:high"]);
  assert.deepEqual(at(run, bind("all"), role(every)), ["cluster-admin:high"]);
  assert.deepEqual(at(run, bind("all"), { ...role(every), metadata: { name: "all", namespace: "tools" } }), ["cluster-admin:high"]);
  assert.deepEqual(at(pod(), bind("cluster-admin", "default")), ["cluster-admin:high"]);
  assert.deepEqual(at(run, bind("view")), []);
  assert.deepEqual(at(run, bind("cluster-admin", "someone")), []);
  assert.deepEqual(at(run, bind("cluster-admin", "notes", "RoleBinding")), []);
  assert.deepEqual(at(run, bind("all"), role([{ apiGroups: ["*"], resources: ["*"], verbs: ["get", "list"] }])), ["cluster-secrets:high"]);
});

test("kubernetes: an account that can read every Secret in the cluster is reported", () => {
  const rbac = { apiVersion: "rbac.authorization.k8s.io/v1" };
  const bind = (role: string, more: Json = {}): Json => ({ ...rbac, kind: "ClusterRoleBinding", metadata: { name: "b" }, roleRef: { kind: "ClusterRole", name: role }, subjects: [{ kind: "ServiceAccount", name: "notes", namespace: "tools" }], ...more });
  const role = (...rules: Json[]): Json => ({ ...rbac, kind: "ClusterRole", metadata: { name: "reader" }, rules });
  const pods = { apiGroups: [""], resources: ["pods", "pods/log"], verbs: ["get", "list", "watch"] };
  const secrets = (more: Json = {}): Json => ({ apiGroups: [""], resources: ["configmaps", "secrets"], verbs: ["get", "list"], ...more });
  const run = pod({}, { serviceAccountName: "notes" });
  const got = (...rules: Json[]): string[] => at(run, bind("reader"), role(...rules));

  for (const rule of [secrets(), secrets({ verbs: ["list"] }), secrets({ verbs: ["watch"] }), secrets({ verbs: ["*"] }), secrets({ resources: ["*"] }), secrets({ apiGroups: ["*"] }), secrets({ apiGroups: ["apps", ""] }), secrets({ resourceNames: [] })]) assert.deepEqual(got(pods, rule), ["cluster-secrets:high"], JSON.stringify(rule));
  // Kubernetes comes with these two, and both can read Secrets.
  for (const name of ["admin", "edit"]) assert.deepEqual(at(run, bind(name)), ["cluster-secrets:high"]);
  const inTools = { ...run, metadata: { name: "notes", namespace: "tools" } };
  for (const name of ["system:serviceaccounts", "system:serviceaccounts:tools"]) assert.deepEqual(at(inTools, bind("edit", { subjects: [{ kind: "Group", name }] })), ["cluster-secrets:high"]);
  // One finding, for the most that it is allowed.
  assert.deepEqual(at(run, bind("edit"), { ...bind("cluster-admin"), metadata: { name: "c" } }), ["cluster-admin:high"]);

  for (const rule of [pods, secrets({ resourceNames: ["notes-token"] }), secrets({ verbs: ["create", "update", "patch", "delete"] }), secrets({ apiGroups: ["apps"] }), secrets({ apiGroups: ["external-secrets.io"], resources: ["*"] }), secrets({ resources: ["secrets/status", "externalsecrets"] }), secrets({ verbs: [] }), { nonResourceURLs: ["*"], verbs: ["*"] }]) assert.deepEqual(got(rule), [], JSON.stringify(rule));
  // What one rule leaves out is not made up for by another.
  assert.deepEqual(got(secrets({ verbs: ["create"] }), { ...pods, resources: ["services"], verbs: ["*"] }), []);
  assert.deepEqual(at(run, bind("view")), []);
  // A role of the chart by such a name says itself what it allows.
  assert.deepEqual(at(run, bind("edit"), { ...role(pods), metadata: { name: "edit" } }), []);
  assert.deepEqual(at(run, bind("edit", { subjects: [{ kind: "ServiceAccount", name: "backup", namespace: "tools" }] })), []);
  assert.deepEqual(at(inTools, bind("edit", { subjects: [{ kind: "Group", name: "system:serviceaccounts:other" }] })), []);
  // In its own namespace only.
  assert.deepEqual(at(run, bind("reader", { kind: "RoleBinding", metadata: { name: "b", namespace: "tools" } }), role(secrets())), []);
  // Nobody uses it.
  assert.deepEqual(at(run, role(secrets())), []);
});

test("kubernetes: settings are followed into config maps and secrets", () => {
  const config = (data: Json): Json => ({ apiVersion: "v1", kind: "ConfigMap", metadata: { name: "notes" }, data });
  const from = { envFrom: [{ configMapRef: { name: "notes" } }] };
  const lb = service({ type: "LoadBalancer" });
  assert.deepEqual(at(pod(from), config({ AUTH_ENABLED: "false" })), ["auth-disabled:high"]);
  assert.deepEqual(at(pod({ env: [{ name: "CORS_ORIGINS", valueFrom: { configMapKeyRef: { name: "notes", key: "cors" } } }] }), config({ cors: "*" })), ["cors-any:medium"]);
  assert.deepEqual(at(pod(from), config({ LOG_LEVEL: "info" }), lb), OPEN);
  // Not here, so it may hold the token.
  assert.deepEqual(at(pod(from), lb), ["no-auth-exposed:low", "service-open:medium"]);
  // What the container sets itself wins.
  assert.deepEqual(at(pod({ ...from, env: [{ name: "AUTH_ENABLED", value: "true" }] }), config({ AUTH_ENABLED: "false" })), []);

  // Put together here, so that no scanner takes it for a real one.
  const key = `ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`;
  const secret = (data: Json): Json => ({ apiVersion: "v1", kind: "Secret", metadata: { name: "notes" }, ...data });
  const uses = pod({ envFrom: [{ secretRef: { name: "notes" } }] });
  assert.deepEqual(at(uses, secret({ stringData: { GITHUB_TOKEN: key } })), ["secret-literal:high"]);
  const r = auditFiles({ "all.yaml": yaml(uses, secret({ data: { GITHUB_TOKEN: Buffer.from(key).toString("base64") } })) });
  assert.deepEqual(checks(r), ["secret-literal:high"]);
  assert.ok(!JSON.stringify(r).includes(key));
  assert.deepEqual(at(uses, secret({ stringData: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } })), []);
  // What the container or a later entry sets instead does not take it out of the manifest.
  const fixed = [{ name: "GITHUB_TOKEN", value: "x" }];
  assert.deepEqual(at(pod({ ...from, env: fixed }), config({ GITHUB_TOKEN: key })), ["secret-literal:high"]);
  assert.deepEqual(at(pod({ envFrom: [{ secretRef: { name: "notes" } }], env: fixed }), secret({ stringData: { GITHUB_TOKEN: key } })), ["secret-literal:high"]);
  assert.deepEqual(at(pod({ env: [{ name: "GITHUB_TOKEN", value: key }, ...fixed] })), ["secret-literal:high"]);
  assert.deepEqual(at(uses, secret({ data: { GITHUB_TOKEN: Buffer.from(key).toString("base64") }, stringData: { GITHUB_TOKEN: "x" } })), ["secret-literal:high"]);
  assert.deepEqual(at(pod({ ...from, env: fixed }), config({ GITHUB_TOKEN: "<token>", AUTH_ENABLED: "true" })), []);
  assert.deepEqual(at(pod({ ...from, env: [{ name: "DB_PASSWORD", value: "${DB}" }] }), config({ DB_PASSWORD: "changeme" })), []);
  // A binary token, or a value that is no base64 yet, is still set; an empty one is not.
  for (const v of [Buffer.from([0, 255, 1, 254]).toString("base64"), "<token>"]) assert.deepEqual(at(uses, secret({ data: { MCP_AUTH_TOKEN: v } }), lb), ["service-open:medium"], v);
  assert.deepEqual(at(uses, secret({ data: { MCP_AUTH_TOKEN: "" } }), lb), OPEN);
});

test("kubernetes: templates and broken or huge manifests are handled", () => {
  assert.equal(auditFiles({ "templates/d.yaml": yaml(pod()).replace("notes-mcp:1.2.0", "notes-mcp:{{ .Values.tag }}") }).summary.files, 0);
  assert.deepEqual(checks(auditFiles({ "d.yaml": `# {{ note }}\n${yaml(pod(), service({ type: "LoadBalancer" }))}` })), OPEN);
  assert.equal(auditFiles({ "d.yaml": `${yaml(pod())}bad: [` }).summary.grade, "N/A");
  const many = Array.from({ length: 1500 }, (_, i) => [
    { ...pod(), metadata: { name: `n${i}` } },
    { ...service({ type: "LoadBalancer" }), metadata: { name: `s${i}` } }
  ]).flat();
  const start = Date.now();
  auditFiles({ "all.yaml": yaml(...many) });
  assert.ok(Date.now() - start < 15_000, `${Date.now() - start} ms`);
});

test("kubernetes: a manifest that is too large to read is said so when it matters", () => {
  const ok = { "mcp.json": { mcpServers: { ok: { command: "node" } } } };
  const pad = "# filler\n".repeat(240_000);
  const note = (name: string, data: string): Json => ({ apiVersion: "v1", kind: "ConfigMap", metadata: { name }, data: { text: data } });
  const unread = (files: Record<string, string | object>): string[] => {
    const r = auditFiles(files);
    assert.equal(r.summary.score, r.unread.length > 0 ? null : 100);
    return r.unread.map((u) => `${u.file}: ${u.reason}`);
  };
  const said = (file: string): string[] => [`${file}: larger than 2 MB`];
  const open = service({ type: "LoadBalancer" });
  const other = pod({ image: "nginx:1.27", name: "web" });
  other.metadata = { name: "web" };

  // The server itself is in it, wherever that is and whatever is around it.
  for (const text of [yaml(pod()) + pad, pad + yaml(other, pod()), `${yaml(note("x", "{{ $labels.pod }}"), pod())}${pad}`, `${pad}${yaml({ apiVersion: "v1", kind: "List", items: [other, pod()] })}`, (yaml(other, pod()) + pad).replaceAll("\n", "\r\n")]) {
    assert.deepEqual(unread({ ...ok, "k8s/all.yaml": text }), said("k8s/all.yaml"));
  }
  // One object that is too large to look into.
  assert.deepEqual(unread({ ...ok, "all.yaml": yaml({ apiVersion: "v1", kind: "List", items: [pod(), note("x", "y".repeat(2.2e6))] }) }), said("all.yaml"));
  // A server is beside it, and what opens it may be in the large file.
  for (const around of [open, ingress(), { apiVersion: "rbac.authorization.k8s.io/v1", kind: "ClusterRoleBinding", metadata: { name: "b" }, subjects: [] }]) {
    assert.deepEqual(unread({ "k8s/server.yaml": yaml(pod(token)), "k8s/rest.yaml": yaml(around) + pad }), said("k8s/rest.yaml"));
  }

  // What comes after the part that is looked at is not known.
  const far = project({ ...ok, "all.yaml": yaml(other), "values.yaml": "a: b\n" });
  for (const name of ["all.yaml", "values.yaml"]) fs.truncateSync(path.join(far, name), 65 * 1024 * 1024);
  assert.deepEqual(audit({ target: far }).unread.map((u) => u.file), ["all.yaml"]);

  // Nothing to do with a server.
  const crd = { apiVersion: "apiextensions.k8s.io/v1", kind: "CustomResourceDefinition", metadata: { name: "notes" } };
  for (const text of [yaml(other, open) + pad, yaml(note("mcp", "notes-mcp")) + pad, `${yaml(other)}# mcp\n${pad}`, `# mcp\n${pad}`, `name: mcp\n${pad}`]) assert.deepEqual(unread({ ...ok, "k8s/all.yaml": text }), []);
  assert.deepEqual(unread({ "k8s/server.yaml": yaml(pod(token)), "k8s/crds.yaml": yaml(crd, note("x", "y")) + pad, "web/all.yaml": yaml(other, open) + pad }), []);
  assert.deepEqual(unread({ ...ok, "chart/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\n", "chart/templates/a.yaml": yaml(other, open) + pad }), []);
  assert.deepEqual(audit({ target: project({ ...ok, "k8s/all.yaml": yaml(pod()) + pad }), exclude: ["k8s"] }).unread, []);
});

test("kubernetes: a template in one document leaves the others to be read", () => {
  const rule = { apiVersion: "monitoring.coreos.com/v1", kind: "PrometheusRule", metadata: { name: "r" }, spec: { groups: [{ name: "g", rules: [{ alert: "A", annotations: { summary: "{{ $labels.pod }} is down" } }] }] } };
  assert.deepEqual(at(rule, pod(), service({ type: "LoadBalancer" })), OPEN);
  assert.deepEqual(at(pod(), service({ type: "LoadBalancer" }), rule), OPEN);
  assert.deepEqual(at({ apiVersion: "v1", kind: "List", items: [pod(), rule, service({ type: "LoadBalancer" })] }), OPEN);
  // What a template says is not known, and neither is what is left of a file that is no YAML without its values.
  assert.deepEqual(at(rule, pod({ image: "registry.example/acme/notes-mcp:{{ tag }}" }), service({ type: "LoadBalancer" })), []);
  const parts = auditFiles({ "a.yaml": `${yaml(pod())}---\n{{- if .Values.open }}\n${yaml(service({ type: "LoadBalancer" }))}{{- end }}\n` });
  assert.deepEqual([parts.summary.files, parts.unread], [0, []]);
});

test("kubernetes: an account that can get to more rights by a detour is reported", () => {
  const rbac = { apiVersion: "rbac.authorization.k8s.io/v1" };
  const bind = (more: Json = {}): Json => ({ ...rbac, kind: "ClusterRoleBinding", metadata: { name: "b" }, roleRef: { kind: "ClusterRole", name: "keeper" }, subjects: [{ kind: "ServiceAccount", name: "notes" }], ...more });
  const role = (...rules: Json[]): Json => ({ ...rbac, kind: "ClusterRole", metadata: { name: "keeper" }, rules });
  const can = (apiGroups: string[], resources: string[], verbs: string[], more: Json = {}): Json => ({ apiGroups, resources, verbs, ...more });
  const run = pod({}, { serviceAccountName: "notes" });
  const got = (...rules: Json[]): string[] => at(run, bind(), role(...rules));
  const RBAC = "rbac.authorization.k8s.io";
  const read = can(["", "apps", "batch"], ["pods", "pods/log", "services", "deployments", "jobs"], ["get", "list", "watch"]);
  assert.deepEqual(got(read), []);

  for (const rule of [can([RBAC], ["clusterroles"], ["escalate"]), can([RBAC], ["roles", "clusterroles"], ["get", "bind"]), can([RBAC], ["*"], ["*"]), can([""], ["users", "groups"], ["impersonate"]), can([""], ["serviceaccounts"], ["impersonate"]), can([""], ["serviceaccounts/token"], ["create"]), can(["*"], ["*/token"], ["create"]), can([""], ["nodes/proxy"], ["get"])]) {
    assert.deepEqual(got(read, rule), ["cluster-escalation:high"], JSON.stringify(rule));
  }
  // What a server that manages workloads is there for.
  for (const rule of [can([""], ["pods"], ["create"]), can(["apps"], ["deployments"], ["get", "patch"]), can(["batch"], ["cronjobs"], ["update"]), can(["apps"], ["*"], ["*"]), can([""], ["pods/exec"], ["create"]), can([""], ["pods/attach"], ["get"])]) {
    assert.deepEqual(got(read, rule), ["cluster-escalation:medium"], JSON.stringify(rule));
  }
  // One finding, for what gets furthest.
  assert.deepEqual(got(can([""], ["pods"], ["create"]), can([RBAC], ["clusterroles"], ["bind"])), ["cluster-escalation:high"]);
  const evidence = (...rules: Json[]): string[] => auditFiles({ "a.yaml": yaml(run, bind(), role(...rules)) }).findings.map((f) => f.evidence);
  assert.deepEqual(evidence(can([""], ["pods"], ["create"])), ["ClusterRoleBinding b to keeper, which can start workloads in every namespace"]);
  // A rule that gives Secrets away counts for that, and another rule for itself.
  const all = can([""], ["*"], ["*"]);
  assert.deepEqual(got(all), ["cluster-secrets:high"]);
  assert.deepEqual(got(all, can(["apps"], ["deployments"], ["create"])), ["cluster-escalation:medium", "cluster-secrets:high"]);

  for (const rule of [
    can([RBAC], ["clusterroles"], ["get", "list", "create", "update"]),
    can([RBAC], ["clusterroles"], ["bind"], { resourceNames: ["view"] }),
    can([""], ["pods/log", "pods/status"], ["get", "create"]),
    can([""], ["pods"], ["delete"]),
    can([""], ["nodes", "serviceaccounts", "services", "configmaps"], ["get", "create", "update", "patch"]),
    can(["apps"], ["deployments/scale"], ["update", "patch"]),
    can(["apps"], ["pods"], ["create"]),
    can(["notes.example"], ["*"], ["*"]),
    can([""], ["*/status"], ["update"])
  ]) assert.deepEqual(got(rule), [], JSON.stringify(rule));
  const start = can([""], ["pods"], ["create"]);
  assert.deepEqual(at(run, bind({ kind: "RoleBinding", metadata: { name: "b", namespace: "tools" } }), role(start)), []);
  assert.deepEqual(at(run, bind({ subjects: [{ kind: "ServiceAccount", name: "other" }] }), role(start)), []);
});

test("kubernetes: a role that is put together from others counts for what they allow", () => {
  const rbac = { apiVersion: "rbac.authorization.k8s.io/v1" };
  const bind = (name: string): Json => ({ ...rbac, kind: "ClusterRoleBinding", metadata: { name: "b" }, roleRef: { kind: "ClusterRole", name }, subjects: [{ kind: "ServiceAccount", name: "notes" }] });
  const part = (name: string, labels: Json, ...rules: Json[]): Json => ({ ...rbac, kind: "ClusterRole", metadata: { name, labels }, rules });
  const sum = (selectors: Json[], more: Json = {}): Json => ({ ...rbac, kind: "ClusterRole", metadata: { name: "all" }, aggregationRule: { clusterRoleSelectors: selectors }, rules: [], ...more });
  const secrets = { apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"] };
  const pods = { apiGroups: [""], resources: ["pods"], verbs: ["get", "list"] };
  const start = { apiGroups: ["apps"], resources: ["deployments"], verbs: ["create"] };
  const run = pod({}, { serviceAccountName: "notes" });
  const picks = { matchLabels: { "notes.example/part": "yes" } };
  const yes = { "notes.example/part": "yes", team: "a" };
  const got = (...objects: Json[]): string[] => at(run, bind("all"), ...objects);

  assert.deepEqual(got(sum([picks]), part("p", yes, pods), part("s", yes, secrets)), ["cluster-secrets:high"]);
  assert.deepEqual(got(part("s", yes, secrets), part("d", yes, start), sum([picks])), ["cluster-escalation:medium", "cluster-secrets:high"]);
  assert.deepEqual(got(sum([picks]), part("s", yes, { apiGroups: ["*"], resources: ["*"], verbs: ["*"] })), ["cluster-admin:high"]);
  const e = (key: string, operator: string, values?: string[]): Json => ({ matchExpressions: [{ key, operator, ...(values ? { values } : {}) }] });
  for (const selector of [{ matchLabels: { team: "a" } }, { ...picks, ...e("team", "NotIn", ["b"]) }, { ...picks, ...e("team", "Exists") }, { ...picks, ...e("x", "DoesNotExist") }, e("team", "In", ["a", "b"]), e("team", "Exists")]) {
    assert.deepEqual(got(sum([{ matchLabels: { no: "one" } }, selector]), part("s", yes, secrets)), ["cluster-secrets:high"], JSON.stringify(selector));
  }
  // `cluster-admin` is a role like any other, so what leaves nothing out takes it in.
  for (const selector of [{}, e("x", "DoesNotExist"), e("team", "NotIn", ["b"])]) assert.deepEqual(got(sum([selector])), ["cluster-admin:high"], JSON.stringify(selector));
  // Through a role that is itself put together, and around in a circle.
  const chain = [sum([{ matchLabels: { a: "1" } }]), { ...sum([picks]), metadata: { name: "mid", labels: { a: "1" } } }];
  assert.deepEqual(got(...chain, part("s", yes, secrets)), ["cluster-secrets:high"]);
  assert.deepEqual(got({ ...sum([picks]), metadata: { name: "all", labels: yes } }, part("p", yes, pods)), []);

  // The finding says which role it comes from.
  const r = auditFiles({ "a.yaml": yaml(run, bind("all"), sum([picks]), part("s", yes, secrets)) });
  assert.deepEqual(r.findings.map((f) => f.evidence), ["ClusterRoleBinding b to all, which can read all Secrets through ClusterRole s"]);

  // Kubernetes puts `view`, `edit` and `admin` together this way.
  const to = (name: string): Json => ({ [`rbac.authorization.k8s.io/aggregate-to-${name}`]: "true" });
  assert.deepEqual(at(run, bind("view"), part("s", to("view"), secrets)), ["cluster-secrets:high"]);
  assert.deepEqual(at(run, bind("view"), part("d", to("view"), start)), ["cluster-escalation:medium"]);
  // What it comes with has the labels too.
  assert.deepEqual(got(sum([{ matchLabels: to("edit") }])), ["cluster-secrets:high"]);

  for (const objects of [
    [sum([picks]), part("p", yes, pods), part("s", { "notes.example/part": "no" }, secrets)],
    [sum([{ ...picks, ...e("team", "In", ["b"]) }]), part("s", yes, secrets)],
    [sum([{ ...picks, ...e("team", "NotIn", ["a"]) }, { ...picks, ...e("team", "DoesNotExist") }, e("team", "Like", ["a"]), e("team", "In")]), part("s", yes, secrets)],
    [sum([]), part("s", yes, secrets)],
    [sum([{ matchLabels: to("view") }]), part("s", to("edit"), secrets)],
    // The cluster writes the rules, whatever the manifest says.
    [sum([picks], { rules: [secrets] }), part("p", yes, pods)]
  ]) assert.deepEqual(got(...objects), [], JSON.stringify(objects));
  assert.deepEqual(at(run, bind("view"), part("s", to("edit"), secrets)), []);
  assert.deepEqual(at(run, bind("view"), part("s", to("view"), pods)), []);
  // A role of one namespace is no part of it.
  assert.deepEqual(got(sum([picks]), { ...part("s", yes, secrets), kind: "Role" }), []);
});
