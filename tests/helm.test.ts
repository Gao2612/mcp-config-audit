import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks } from "./helpers.js";

const HELPERS = `{{/* Names */}}
{{- define "notes.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- define "notes.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}
{{- define "notes.selector" -}}
app.kubernetes.io/name: {{ include "notes.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
`;
const DEPLOYMENT = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "notes.fullname" . }}
spec:
  template:
    metadata:
      labels:
        {{- include "notes.selector" . | nindent 8 }}
    spec:
      serviceAccountName: {{ include "notes.fullname" . }}
      {{- with .Values.podSecurityContext }}
      securityContext:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      containers:
        - name: {{ .Chart.Name }}
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
          securityContext:
            {{- toYaml .Values.securityContext | nindent 12 }}
          args:
            - --port
            - {{ .Values.port | quote }}
          env:
            {{- range $k, $v := .Values.env }}
            - name: {{ $k }}
              value: {{ $v | quote }}
            {{- end }}
            {{- if .Values.auth.enabled }}
            - name: MCP_AUTH_TOKEN
              valueFrom:
                secretKeyRef:
                  name: {{ required "auth.secret is needed" .Values.auth.secret }}
                  key: token
            {{- end }}
`;
const SERVICE = `apiVersion: v1
kind: Service
metadata:
  name: {{ include "notes.fullname" . }}
spec:
  type: {{ .Values.service.type }}
  ports:
    - port: {{ .Values.service.port }}
      targetPort: {{ .Values.port }}
  selector:
    {{- include "notes.selector" . | nindent 4 }}
`;
const INGRESS = `{{- if .Values.ingress.enabled -}}
{{- $full := include "notes.fullname" . -}}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ $full }}
  {{- with .Values.ingress.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  rules:
    {{- range .Values.ingress.hosts }}
    - host: {{ .host | quote }}
      http:
        paths:
          {{- range .paths }}
          - path: {{ .path }}
            backend:
              service:
                name: {{ $full }}
                port:
                  number: {{ $.Values.service.port }}
          {{- end }}
    {{- end }}
{{- end }}
`;
interface Values {
  [key: string]: unknown;
}
const VALUES: Values = { image: { repository: "registry.example/acme/notes", tag: "" }, port: 8000, env: { LOG_LEVEL: "info" }, auth: { enabled: false, secret: "" }, securityContext: {}, podSecurityContext: {}, service: { type: "ClusterIP", port: 80 }, ingress: { enabled: false, annotations: {}, hosts: [{ host: "notes.example", paths: [{ path: "/" }] }] } };
const chart = (values: Values = {}, files: Record<string, string> = {}): Record<string, string> => ({
  "chart/Chart.yaml": "apiVersion: v2\nname: notes-mcp\nversion: 0.1.0\nappVersion: \"1.2.0\"\n",
  "chart/values.yaml": JSON.stringify({ ...VALUES, ...values }, null, 2),
  "chart/templates/_helpers.tpl": HELPERS,
  "chart/templates/deployment.yaml": DEPLOYMENT,
  "chart/templates/service.yaml": SERVICE,
  "chart/templates/ingress.yaml": INGRESS,
  ...files
});
const at = (values?: Values, files?: Record<string, string>) => checks(auditFiles(chart(values, files)));
const OPEN = ["no-auth-exposed:high", "service-open:medium"];
const NEAR = ["no-auth-network:low"];
const lb = { service: { type: "LoadBalancer", port: 80 } };

test("helm: what a chart sets up by default is audited", () => {
  assert.deepEqual(at(lb), OPEN);
  assert.deepEqual(at({ service: { type: "NodePort", port: 80 } }), OPEN);
  assert.deepEqual(at({ ingress: { ...(VALUES.ingress as Values), enabled: true } }), OPEN);
  assert.deepEqual(at({ env: { AUTH_ENABLED: "false" } }), ["auth-disabled:high", ...NEAR].filter((x) => x !== NEAR[0]));
  assert.deepEqual(at({ securityContext: { privileged: true } }), ["isolation-off:high", ...NEAR]);
  // The finding points into the template, at the line that has the value.
  const r = auditFiles(chart(lb));
  assert.deepEqual(r.findings.map((f) => [f.check, f.file, f.line, f.server, f.evidence]), [
    ["no-auth-exposed", "chart/templates/service.yaml", 6, "notes-mcp", "Service release-name-notes-mcp (LoadBalancer)"],
    ["service-open", "chart/templates/service.yaml", 6, "notes-mcp", "Service release-name-notes-mcp (LoadBalancer)"]
  ]);
  assert.deepEqual(r.audited, [{ file: "chart/templates/deployment.yaml", kinds: ["kubernetes"], servers: ["notes-mcp"] }]);
});

test("helm: what is off by default, or signed in, is not reported as open", () => {
  assert.deepEqual(at(), NEAR);
  assert.deepEqual(at({ ...lb, auth: { enabled: true, secret: "notes" } }), ["service-open:medium"]);
  // The one who installs it has to name the secret, so there is one.
  assert.deepEqual(at({ ...lb, auth: { enabled: true, secret: "" } }), ["service-open:medium"]);
  assert.deepEqual(at({ ingress: { ...(VALUES.ingress as Values), enabled: true, annotations: { "nginx.ingress.kubernetes.io/auth-url": "https://login.example" } } }), NEAR);
  assert.deepEqual(at({ securityContext: { privileged: false, capabilities: { drop: ["ALL"] } } }), NEAR);
  // A chart for something else.
  assert.equal(auditFiles({ ...chart(lb), "chart/Chart.yaml": "apiVersion: v2\nname: website\nversion: 0.1.0\n" }).summary.files, 0);
});

/** What a template prints for the values of the tests, on a line of a config map that the server takes. */
function printed(expression: string, values: Values = {}, files: Record<string, string> = {}): string {
  const r = auditFiles(chart(values, { ...files, "chart/templates/service.yaml": `apiVersion: v1\nkind: Service\nmetadata:\n  name: ${"{{"} ${expression} | quote }}\nspec:\n  type: LoadBalancer\n  selector:\n    app.kubernetes.io/instance: release-name\n` }));
  assert.equal(r.unread.length, 0, JSON.stringify(r.unread));
  return /^Service (.*) \(LoadBalancer\)$/s.exec(r.findings.find((f) => f.check === "service-open")?.evidence ?? "")?.[1] ?? "(nothing)";
}

test("helm: expressions come out as Helm prints them", () => {
  const v = { a: { b: ["x", "y"], c: 3, d: false, e: "", "k-1": "v" }, name: "My Name" };
  for (const [expression, want] of [
    ['printf "%s-%d-%v" "n" 7 true', "n-7-true"],
    [".Values.a.c", "3"],
    [".Values.name | lower | replace \" \" \"-\" | trunc 5 | trimSuffix \"-\"", "my-na"],
    ['default "d" .Values.a.e', "d"],
    ['ternary "yes" "no" .Values.a.d', "no"],
    ['(index .Values.a "k-1")', "v"],
    ['index .Values.a.b 1', "y"],
    ['join "," .Values.a.b', "x,y"],
    ['(dict "p" "q").p', "q"],
    ['get (merge (dict "p" "own") (dict "p" "other" "z" "more")) "p"', "own"],
    ['get (mergeOverwrite (dict "p" "own") (dict "p" "other")) "p"', "other"],
    ['dig "a" "zz" "none" .Values', "none"],
    ['coalesce .Values.a.e .Values.missing "c"', "c"],
    ['add 1 2 3', "6"],
    ['tpl "{{ .Chart.Name }}" .', "notes-mcp"],
    ['"aGk=" | b64dec', "hi"],
    ['ternary "new" "old" (semverCompare ">=1.19-0" .Capabilities.KubeVersion.Version)', "new"],
    ['(and .Values.a.d "x") | toString', "false"],
    ['(or .Values.a.e "x")', "x"],
    ["len .Values.a.b", "2"],
    ["kindOf .Values.a", "map"],
    ['toJson .Values.a.b | replace "\\"" ""', "[x,y]"],
    ["`raw }} text`", "raw }} text"]
  ] as const) assert.equal(printed(expression, v), want, expression);
});

test("helm: what is only known at install time is not guessed", () => {
  assert.equal(printed("randAlphaNum 8"), "${set-at-install}");
  assert.equal(printed('printf "n-%s" (noSuchFunction 1)'), "n-${set-at-install}");
  assert.equal(printed('include "library.name" .'), "${set-at-install}");
  const env = (condition: string): Record<string, string> => ({
    "chart/templates/deployment.yaml": DEPLOYMENT.replace("{{- if .Values.auth.enabled }}", `{{- if ${condition} }}`)
  });
  // There may be a token, so this is a hint and no more.
  assert.deepEqual(at(lb, env('eq (include "library.auth" .) "on"')), ["no-auth-exposed:low", "service-open:medium"]);
  assert.deepEqual(at(lb, env('and .Values.auth.enabled (include "library.auth" .)')), OPEN);
  // A token that is made while it is installed is one.
  const secret = { "chart/templates/secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  MCP_AUTH_TOKEN: {{ randAlphaNum 32 | b64enc }}\n", "chart/templates/deployment.yaml": DEPLOYMENT.replace("          env:\n", "          envFrom:\n            - secretRef:\n                name: s\n          env:\n") };
  assert.deepEqual(at(lb, secret), ["service-open:medium"]);
  // Labels from a library chart that is not here do not hide the rest of the object.
  assert.deepEqual(at(lb, { "chart/templates/service.yaml": SERVICE.replace("spec:\n", '  labels:\n    {{- include "library.labels" . | nindent 4 }}\nspec:\n') }), OPEN);
  // When the whole object comes from one, that is said, and there is no grade.
  const r = auditFiles(chart({}, { "chart/templates/deployment.yaml": '{{ include "library.deployment" . }}\n' }));
  assert.equal(r.summary.grade, "N/A");
  assert.deepEqual(r.unread, [{ file: "chart/templates/deployment.yaml", reason: "the template could not be filled in: it uses a template that is not here" }]);
});

test("helm: a chart inside a chart takes its values from both", () => {
  const inside = (parent: Values, about = ""): Record<string, string> => ({
    ...Object.fromEntries(Object.entries(chart()).map(([k, v]) => [k.replace("chart/", "all/charts/notes/"), v])),
    "all/Chart.yaml": `apiVersion: v2\nname: everything\nversion: 0.1.0\n${about}`,
    "all/values.yaml": JSON.stringify(parent)
  });
  const run = (parent: Values, about?: string) => checks(auditFiles(inside(parent, about)));
  assert.deepEqual(run({}), NEAR);
  assert.deepEqual(run({ "notes-mcp": lb }), OPEN);
  const optional = "dependencies:\n  - name: notes-mcp\n    condition: notes-mcp.enabled\n";
  assert.deepEqual(run({ "notes-mcp": { ...lb, enabled: true } }, optional), OPEN);
  assert.deepEqual(run({ "notes-mcp": { ...lb, enabled: false } }, optional), []);
  assert.deepEqual(run({ web: lb }, "dependencies:\n  - name: notes-mcp\n    alias: web\n"), OPEN);
});

test("helm: tests of the chart and the database next to it are not servers", () => {
  const extra = (container: string, hook = ""): Record<string, string> => ({ "chart/templates/extra.yaml": `apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n  annotations: { ${hook} }\nspec:\n  hostNetwork: true\n  containers:\n    - ${container}\n` });
  const count = (files: Record<string, string>) => auditFiles(chart({}, files)).summary.servers;
  assert.equal(count({}), 1);
  assert.equal(count(extra("{ name: mcp-check, image: 'curl:1' }")), 2);
  assert.equal(count(extra("{ name: mcp-check, image: 'curl:1' }", '"helm.sh/hook": test')), 1);
  assert.equal(count(extra("{ name: mcp-postgres, image: 'docker.io/library/postgres:16' }")), 1);
  assert.equal(count(extra("{ name: db, image: 'acme/postgres-mcp:1' }")), 2);
});

test("helm: broken and hostile charts end in an answer, not in a crash", () => {
  const broken = (template: string) => auditFiles(chart({}, { "chart/templates/x.yaml": template }));
  for (const t of ["{{", "{{ if }}", "{{ if .Values.a }}", "{{ end }}", "{{ else }}", "{{ (1 }}", "{{ define }}", "{{/* open", '{{ "a }}', "{{ | }}", "kind: [{{ 1 }}", "{{ range $i := until 9 }}", '{{ tpl "{{" . }}']) {
    const r = broken(t);
    assert.equal(r.summary.grade, "N/A", t);
    assert.equal(r.unread[0].file, "chart/templates/x.yaml", t);
  }
  assert.equal(auditFiles(chart({}, { "chart/values.yaml": "a: [" })).summary.grade, "N/A");
  const start = Date.now();
  for (const t of [
    '{{ define "a" }}{{ include "a" . }}{{ end }}{{ include "a" . }}',
    '{{ define "a" }}{{ include "a" . }}{{ include "a" . }}{{ end }}{{ include "a" . }}',
    "{{ range until 1000 }}{{ range until 1000 }}{{ range until 1000 }}x{{ end }}{{ end }}{{ end }}",
    '{{ repeat 999999999 "x" }}',
    '{{ $x := "xxxxxxxxxx" }}{{ range until 60 }}{{ $x = printf "%s%s" $x $x }}{{ end }}{{ $x }}',
    '{{ $x := list 1 }}{{ range until 60 }}{{ $x = list $x $x }}{{ end }}{{ toYaml $x }}',
    '{{ $d := dict }}{{ $_ := set $d "self" $d }}{{ toYaml $d }}',
    '{{ tpl "{{ tpl .Values.t . }}" . }}{{ replace "" "x" "y" }}{{ $s := repeat 1000000 "a" }}{{ replace "a" $s $s }}',
    '{{ regexMatch "^(a+)+$" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!" }}{{ $s := repeat 6000000 "a" }}{{ nindent 200 (replace "a" "\\n" $s) }}'
  ]) assert.equal(broken(t).summary.grade, "N/A", t);
  assert.ok(Date.now() - start < 20_000, `${Date.now() - start} ms`);
  // A string that is not closed, over a file of nearly the largest size, and a chart full of them.
  const long = (unit: string, size = 1_900_000): string => `{{ ${unit.repeat(size / unit.length)} }}`;
  const strings = ['"a\\', "'a\\", "`a ` `", '"a" ', "$ ", '"a\\\n'];
  const all = Date.now();
  for (const unit of strings) {
    const r = broken(long(unit));
    assert.equal(r.summary.grade, "N/A", unit);
  }
  auditFiles(chart({}, Object.fromEntries(strings.flatMap((unit, i) => [0, 1, 2, 3].map((n) => [`chart/templates/${i}-${n}.yaml`, long(unit)])))));
  auditFiles(chart({}, Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`chart/templates/s${i}.yaml`, long(strings[i % 3], 60_000)]))));
  assert.ok(Date.now() - all < 20_000, `${Date.now() - all} ms`);
  // Nothing outside the chart is read.
  assert.equal(printed('.Files.Get "../secret.txt"', {}, { "secret.txt": "hidden" }), "");
  assert.equal(printed('.Files.Get "note.txt"', {}, { "chart/note.txt": "shown" }), "shown");
});
