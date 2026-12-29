import assert from "node:assert/strict";
import test from "node:test";
import zlib from "node:zlib";
import { auditFiles, checks, tar, type TarEntry, tgz } from "./helpers.js";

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
    ["`raw }} text`", "raw }} text"],
    // A version with parts left out, and the short forms of a range.
    ...([
      ["1.2", "1.2.7", true], ["1.2", "1.3.0", false], ["1.x", "1.9.0", true], ["1.x.x", "2.0.0", false], ["*", "7.1.0", true], ["v1", "1.4.0", true],
      ["^1.2.3", "1.9.0", true], ["^1.2.3", "1.2.2", false], ["^1.2.3", "2.0.0", false], ["^0.2.3", "0.2.9", true], ["^0.2.3", "0.3.0", false], ["^0.0.3", "0.0.4", false], ["^0", "0.9.1", true],
      ["~1.2.3", "1.2.9", true], ["~1.2.3", "1.3.0", false], ["~1", "1.9.0", true], ["~1.2", "1.3.0", false],
      [">1.2", "1.2.9", false], [">1.2", "1.3.0", true], ["<=1.2", "1.2.9", true], ["!=1.2", "1.2.9", false], [">=1.2 <2", "1.5.0", true], [">= 1.2, < 1.4", "1.5.0", false], ["1.0.0 || ^2.1.0", "2.3.0", true]
    ] as const).map(([range, version, want]): [string, string] => [`semverCompare "${range}" "${version}" | toString`, String(want)])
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

/** The chart of these tests inside another one, packed the way `helm dependency update` leaves it there. */
const NAME = "all/charts/notes-mcp-0.1.0.tgz";
const files = (values: Values = {}, more: Record<string, string> = {}): Record<string, string> => Object.fromEntries(Object.entries(chart(values, more)).map(([k, v]) => [k.replace("chart/", "notes-mcp/"), v]));
const around = (archive: Buffer, parent: Values = {}, about = ""): Record<string, string | Buffer> => ({ "all/Chart.yaml": `apiVersion: v2\nname: everything\nversion: 0.1.0\n${about}`, "all/values.yaml": JSON.stringify(parent), [NAME]: archive });

test("helm: a packed chart inside a chart is audited like a folder", () => {
  const run = (parent: Values, about?: string) => checks(auditFiles(around(tgz(files()), parent, about)));
  assert.deepEqual(run({}), NEAR);
  assert.deepEqual(run({ "notes-mcp": lb }), OPEN);
  const optional = "dependencies:\n  - name: notes-mcp\n    condition: notes-mcp.enabled\n";
  assert.deepEqual(run({ "notes-mcp": { ...lb, enabled: true } }, optional), OPEN);
  assert.deepEqual(run({ "notes-mcp": { ...lb, enabled: false } }, optional), []);
  assert.deepEqual(run({ web: lb }, "dependencies:\n  - name: notes-mcp\n    alias: web\n"), OPEN);
  // The finding says which archive, which file in it and which line.
  const r = auditFiles(around(tgz(files(lb))));
  assert.deepEqual(r.findings.map((f) => [f.check, f.file, f.line]), [["no-auth-exposed", `${NAME}!/templates/service.yaml`, 6], ["service-open", `${NAME}!/templates/service.yaml`, 6]]);
  assert.deepEqual(r.audited.map((a) => a.file), [`${NAME}!/templates/deployment.yaml`]);
  assert.deepEqual(r.unread, []);
});

test("helm: a packed chart can hold others, and long names in every form that tar has", () => {
  const inner = Object.entries(files(lb));
  const within = (name: string, archive: Buffer): Buffer => tgz([{ name: "outer/Chart.yaml", data: "apiVersion: v2\nname: outer\nversion: 1.0.0\n" }, { name: `outer/charts/${name}`, data: archive }]);
  assert.deepEqual(checks(auditFiles(around(within("notes-mcp-0.1.0.tgz", tgz(files(lb)))))), OPEN);
  const folder = tgz([{ name: "outer/Chart.yaml", data: "apiVersion: v2\nname: outer\nversion: 1.0.0\n" }, ...inner.map(([k, data]) => ({ name: `outer/charts/${k}`, data }))]);
  assert.deepEqual(checks(auditFiles(around(folder))), OPEN);
  const long = `notes-mcp/templates/${"d".repeat(60)}/${"e".repeat(60)}/service.yaml`;
  const rest = inner.filter(([k]) => !k.endsWith("service.yaml")).map(([name, data]) => ({ name, data }));
  const record = (text: string): string => {
    let n = text.length + 3;
    while (`${n} ${text}\n`.length !== n) n++;
    return `${n} ${text}\n`;
  };
  const service = SERVICE.replace("{{ .Values.service.type }}", "LoadBalancer");
  const forms: TarEntry[][] = [
    [{ name: "././@LongLink", type: "L", data: `${long}\0` }, { name: long.slice(0, 100), data: service }],
    [{ name: "PaxHeaders/service.yaml", type: "x", data: record("mtime=1.5") + record(`path=${long}`) }, { name: "short", data: service }],
    [{ name: `${"e".repeat(60)}/service.yaml`, prefix: `notes-mcp/templates/${"d".repeat(60)}`, data: service }],
    [{ name: "notes-mcp\\templates\\service.yaml", data: service }],
    [{ name: "pax_global_header", type: "g", data: record("comment=x") }, { name: "notes-mcp/templates/", type: "5" }, { name: "notes-mcp/./templates//service.yaml", data: service }]
  ];
  for (const [i, form] of forms.entries()) assert.deepEqual(checks(auditFiles(around(tgz([...rest, ...form])))), OPEN, `form ${i}`);
});

test("helm: a template that comes from a packed library chart is filled in", () => {
  const library = tgz({ "library/Chart.yaml": "apiVersion: v2\nname: library\ntype: library\nversion: 1.0.0\n", "library/templates/_auth.tpl": '{{- define "library.auth" -}}{{ if .Values.auth.enabled }}on{{ end }}{{- end }}' });
  const deployment = DEPLOYMENT.replace("{{- if .Values.auth.enabled }}", '{{- if eq (include "library.auth" .) "on" }}');
  const run = (values: Values) => checks(auditFiles({ ...chart({ ...lb, ...values }, { "chart/templates/deployment.yaml": deployment }), "chart/charts/library-1.0.0.tgz": library }));
  // Without the library this was only a hint.
  assert.deepEqual(run({}), OPEN);
  assert.deepEqual(run({ auth: { enabled: true, secret: "notes" } }), ["service-open:medium"]);
});

test("helm: a packed chart that is not used, or has nothing to do with MCP is left alone", () => {
  // Helm passes over names like these.
  assert.deepEqual(checks(auditFiles({ ...around(Buffer.alloc(0)), [NAME]: "", "all/charts/_notes-mcp-0.1.0.tgz": tgz(files(lb)) })).length, 0);
  const website = tgz(Object.fromEntries(Object.entries(files(lb)).map(([k, v]) => [k, v.replaceAll("notes-mcp", "website")])));
  const other = { "all/Chart.yaml": "apiVersion: v2\nname: everything\nversion: 0.1.0\n" };
  assert.deepEqual(auditFiles({ ...other, "all/charts/website-0.1.0.tgz": website }).audited, []);
  assert.deepEqual(auditFiles({ ...other, "all/charts/website-0.1.0.tgz": "broken" }).unread, []);
  // An npm package is no chart, wherever it is.
  assert.deepEqual(auditFiles({ "charts/notes-mcp-1.0.0.tgz": tgz({ "package/package.json": "{}" }) }).unread, []);
});

test("helm: a packed chart that cannot be read is named, and there is no score", () => {
  const list = Object.entries(files(lb)).map(([name, data]): TarEntry => ({ name, data }));
  const whole = tar(list);
  const changed = Buffer.from(whole);
  changed[3] ^= 1;
  const cases: [string, Buffer, RegExp][] = [
    ["no gzip", Buffer.from("no archive"), /not a gzip/],
    ["cut short", tgz(files(lb)).subarray(0, 300), /damaged/],
    ["cut between", zlib.gzipSync(whole.subarray(0, 700)), /damaged/],
    ["checksum", zlib.gzipSync(changed), /damaged/],
    ["twice", tgz([...list, list[1]]), /twice/],
    ["outside", tgz([...list, { name: "notes-mcp/../../x.yaml", data: "a" }]), /outside/],
    ["no chart", tgz({ "package/package.json": "{}" }), /no Chart\.yaml/],
    ["huge", tgz([...list, { name: "notes-mcp/big.bin", data: Buffer.alloc(80 * 1024 * 1024) }]), /larger than/],
    ["large template", tgz([...list, { name: "notes-mcp/templates/big.yaml", data: Buffer.alloc(3 * 1024 * 1024, "# a\n") }]), /too large/]
  ];
  for (const [about, archive, why] of cases) {
    const r = auditFiles(around(archive));
    assert.equal(r.summary.grade, "N/A", about);
    assert.match(r.unread.map((u) => `${u.file}: ${u.reason}`).join("\n"), why, about);
    assert.ok(r.unread[0]?.file.startsWith(NAME), about);
  }
  // A link in an archive is not followed, and is no reason to stop.
  assert.deepEqual(checks(auditFiles(around(tgz([...list, { name: "notes-mcp/templates/x.yaml", type: "2" }])))), OPEN);
});

test("helm: archives made to grow are read in bounded time", () => {
  const start = Date.now();
  const bomb = tgz([{ name: "a-mcp/Chart.yaml", data: "name: a-mcp\nversion: 1.0.0\n" }, { name: "a-mcp/x", data: Buffer.alloc(60 * 1024 * 1024) }]);
  auditFiles({ ...around(bomb), ...Object.fromEntries(Array.from({ length: 150 }, (_, i) => [`all/charts/a-mcp-${i}.tgz`, bomb])) });
  // One that holds others that hold others.
  let nested = bomb;
  for (let i = 0; i < 8; i++) nested = tgz([{ name: "n-mcp/Chart.yaml", data: "name: n-mcp\nversion: 1.0.0\n" }, ...[0, 1, 2].map((k) => ({ name: `n-mcp/charts/${k}.tgz`, data: nested }))]);
  auditFiles(around(nested));
  auditFiles(around(tgz(Array.from({ length: 60_000 }, (_, i) => ({ name: `n-mcp/templates/${i}.yaml`, data: "a" })))));
  assert.ok(Date.now() - start < 20_000, `${Date.now() - start} ms`);
});

/** The packed chart again as a folder, changed. */
const beside = (values: Values, more: Record<string, string> = {}, folder = "notes-mcp"): Record<string, string> => Object.fromEntries(Object.entries(files(values, more)).map(([k, v]) => [k.replace("notes-mcp/", `all/charts/${folder}/`), v]));
const places = (tree: Record<string, string | Buffer>) => auditFiles(tree).findings.map((f) => `${f.check}:${f.severity} ${f.file.replace(/^all\/charts\//, "")}`).sort();

test("helm: a packed chart and a folder of one name that differ are both audited, because Helm may take either", () => {
  const packedOpen = ["no-auth-exposed:high notes-mcp-0.1.0.tgz!/templates/service.yaml", "service-open:medium notes-mcp-0.1.0.tgz!/templates/service.yaml"];
  // Closed in the folder, open in the archive.
  assert.deepEqual(places({ ...around(tgz(files(lb))), ...beside({}) }), [...packedOpen, "no-auth-network:low notes-mcp/templates/service.yaml"].sort());
  // And the other way round.
  assert.deepEqual(places({ ...around(tgz(files())), ...beside(lb) }), ["no-auth-exposed:high notes-mcp/templates/service.yaml", "no-auth-network:low notes-mcp-0.1.0.tgz!/templates/service.yaml", "service-open:medium notes-mcp/templates/service.yaml"]);
  // A folder with nothing in it but its name.
  assert.deepEqual(places({ ...around(tgz(files(lb))), "all/charts/notes-mcp/Chart.yaml": "apiVersion: v2\nname: notes-mcp\nversion: 0.1.0\n" }), packedOpen);
  // Values of the chart around them go to each, and not from one to the other.
  assert.deepEqual(places({ ...around(tgz(files({ auth: { enabled: true, secret: "notes" } })), { "notes-mcp": lb }), ...beside({}) }), ["no-auth-exposed:high notes-mcp/templates/service.yaml", "service-open:medium notes-mcp/templates/service.yaml"]);
  assert.deepEqual(places({ ...around(tgz(files(lb)), { "notes-mcp": { enabled: false } }, "dependencies:\n  - name: notes-mcp\n    condition: notes-mcp.enabled\n"), ...beside({}) }), []);
  // Another version is a chart of the same name as well.
  assert.deepEqual(places({ ...around(tgz(files(lb))), ...beside({}, { "chart/Chart.yaml": "apiVersion: v2\nname: notes-mcp\nversion: 0.2.0\n" }) }), [...packedOpen, "no-auth-network:low notes-mcp/templates/service.yaml"].sort());
  // Two archives of one name.
  assert.deepEqual(places({ ...around(tgz(files(lb))), "all/charts/a.tgz": tgz(files()) }), [...packedOpen, "no-auth-network:low a.tgz!/templates/service.yaml"].sort());
});

test("helm: a packed chart that says the same as the folder adds nothing", () => {
  const folder = ["no-auth-exposed:high notes-mcp/templates/service.yaml", "service-open:medium notes-mcp/templates/service.yaml"];
  assert.deepEqual(places({ ...around(tgz(files(lb))), ...beside(lb) }), folder);
  // `helm package` writes Chart.yaml anew, and a checkout on Windows changes the ends of lines.
  const rewritten = tgz({ ...files(lb), "notes-mcp/Chart.yaml": "version: 0.1.0\nappVersion: 1.2.0\nname: notes-mcp\napiVersion: v2\n" });
  assert.deepEqual(places({ ...around(rewritten), ...Object.fromEntries(Object.entries(beside(lb)).map(([k, v]) => [k, v.replaceAll("\n", "\r\n")])) }), folder);
  // One is changed elsewhere: what both have is reported once.
  const r = auditFiles({ ...around(tgz(files(lb, { "chart/templates/notes.yaml": "# new\n" }))), ...beside(lb) });
  assert.deepEqual(r.findings.map((f) => f.file), ["all/charts/notes-mcp/templates/service.yaml", "all/charts/notes-mcp/templates/service.yaml"]);
  assert.equal(r.summary.servers, 1);
  // More of one name than anyone has by accident are named.
  const many = auditFiles({ ...around(tgz(files(lb))), ...Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`all/charts/n${i}.tgz`, tgz(files({ port: 9000 + i }))])) });
  assert.equal(many.summary.grade, "N/A");
  assert.match(many.unread[0].reason, /charts of the same name/);
});

const TWICE = "dependencies:\n  - name: notes-mcp\n    alias: team\n  - name: notes-mcp\n    alias: public\n    condition: public.enabled\n";
const found = (tree: Record<string, string | Buffer>) => auditFiles(tree).findings.map((f) => `${f.check}:${f.severity} ${f.evidence}`).sort();

test("helm: a chart that is used under two names is audited with the values of each", () => {
  const run = (parent: Values, about = TWICE) => found({ ...around(tgz(files()), parent, about) });
  const open = (name: string) => [`no-auth-exposed:high Service release-name-${name} (LoadBalancer)`, `service-open:medium Service release-name-${name} (LoadBalancer)`];
  const near = "no-auth-network:low Service release-name-";
  // Closed under the first name, open under the second.
  assert.deepEqual(run({ public: lb }).filter((f) => !f.startsWith("no-auth-network")), open("public"));
  assert.deepEqual(run({ team: lb }).filter((f) => !f.startsWith("no-auth-network")), open("team"));
  assert.deepEqual(run({ team: lb, public: lb }), [...open("public"), ...open("team")].sort());
  // Each name has a condition of its own, and values under the chart's real name go nowhere.
  assert.deepEqual(run({ public: { ...lb, enabled: false } }).filter((f) => !f.startsWith(near)), []);
  assert.deepEqual(run({ "notes-mcp": lb }).filter((f) => !f.startsWith("no-auth-network")), []);
  assert.deepEqual(run({ team: lb, public: { ...lb, auth: { enabled: true, secret: "notes" } } }), [...open("team"), open("public")[1]].sort());
  // Under its own name and another one.
  assert.deepEqual(run({ public: lb }, "dependencies:\n  - name: notes-mcp\n  - name: notes-mcp\n    alias: public\n").filter((f) => !f.startsWith("no-auth-network")), open("public"));
  const r = auditFiles(around(tgz(files()), { public: lb }, TWICE));
  assert.equal(r.summary.servers, 2);
  assert.deepEqual([...new Set(r.findings.map((f) => f.file))], [`${NAME}!/templates/service.yaml`]);
});

test("helm: tags and the older requirements.yaml switch charts off as well", () => {
  const closed = (tree: Record<string, string | Buffer>) => assert.deepEqual(checks(auditFiles(tree)), []);
  const deps = (more: string) => `dependencies:\n  - name: notes-mcp\n    condition: notes-mcp.enabled\n    tags: [front, back]\n${more}`;
  const run = (parent: Values) => around(tgz(files(lb)), parent, deps(""));
  closed(run({ tags: { front: false } }));
  closed(run({ tags: { front: false, back: false } }));
  for (const parent of [{}, { tags: { front: true, back: false } }, { tags: { other: false } }, { tags: { front: false }, "notes-mcp": { enabled: true } }]) assert.deepEqual(checks(auditFiles(run(parent))), OPEN, JSON.stringify(parent));
  // The first version of the format has a file of its own for this.
  const older = (parent: Values, api = "v1") => ({ ...around(tgz(files()), parent), "all/Chart.yaml": `apiVersion: ${api}\nname: everything\nversion: 0.1.0\n`, "all/requirements.yaml": TWICE });
  assert.deepEqual(found(older({ public: lb })).filter((f) => !f.startsWith("no-auth-network")).length, 2);
  assert.deepEqual(found(older({ public: lb }, "v2")).filter((f) => !f.startsWith("no-auth-network")).length, 2);
  assert.deepEqual(found(older({ public: { ...lb, enabled: false } })).filter((f) => !f.startsWith("no-auth-network")), []);
});

test("helm: a server is still one when its chart has another name", () => {
  const with_ = (alias: string, more: Record<string, string> = {}) => auditFiles(around(tgz(files(lb, more)), {}, `dependencies:\n  - name: notes-mcp\n    alias: "${alias}"\n`));
  assert.deepEqual(checks(with_("web")), OPEN);
  // Only as a word of its own: the database next to it does not become a server.
  const database = { "chart/templates/db.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: data\nspec:\n  hostNetwork: true\n  containers:\n    - { name: data, image: 'acme/cache:1' }\n" };
  assert.equal(with_("a", database).summary.servers, 1);
  for (const odd of ["(+", "\\\\", "[a-", "$&", "x".repeat(5000)]) assert.ok(with_(odd).summary.files > 0 || with_(odd).unread.length > 0 || odd.length > 200, odd);
});

test("helm: the version that a chart asks for says which one gets the name", () => {
  const other = (values: Values) => tgz(files(values, { "chart/Chart.yaml": "apiVersion: v2\nname: notes-mcp\nversion: 2.0.0\n" }));
  const about = (first: string, second: string) => `dependencies:\n  - name: notes-mcp\n    version: "${first}"\n    alias: old\n  - name: notes-mcp\n    version: "${second}"\n    alias: new\n`;
  const run = (parent: Values, deps: string) => found({ ...around(tgz(files()), parent, deps), "all/charts/notes-mcp-2.0.0.tgz": other({}) }).filter((f) => !f.startsWith("no-auth-network"));
  assert.deepEqual(run({ old: lb }, about("~0.1.0", "^2.0.0")), ["no-auth-exposed:high Service release-name-old (LoadBalancer)", "service-open:medium Service release-name-old (LoadBalancer)"]);
  assert.deepEqual(run({ new: lb }, about("0.x", ">=2")), ["no-auth-exposed:high Service release-name-new (LoadBalancer)", "service-open:medium Service release-name-new (LoadBalancer)"]);
  // One that nobody asks for is installed too, under its own name.
  assert.deepEqual(run({ "notes-mcp": lb }, "dependencies:\n  - name: notes-mcp\n    version: 0.1.0\n    alias: old\n"), ["no-auth-exposed:high Service release-name-notes-mcp (LoadBalancer)", "service-open:medium Service release-name-notes-mcp (LoadBalancer)"]);
  // A range that is not understood keeps nothing back.
  assert.equal(run({ old: lb }, "dependencies:\n  - name: notes-mcp\n    version: 0.0.1 - 3\n    alias: old\n").length, 2);
});

test("helm: charts that take in each other's names many times over end in an answer", () => {
  const names = (n: number) => `dependencies:\n${Array.from({ length: n }, (_, i) => `  - name: inner\n    alias: a${i}\n`).join("")}`;
  const tree: Record<string, string> = {};
  for (let depth = 0, dir = "mcp/"; depth < 5; depth++, dir += "charts/inner/") Object.assign(tree, { [`${dir}Chart.yaml`]: `apiVersion: v2\nname: ${depth === 0 ? "all-mcp" : "inner"}\nversion: 1.0.0\n${names(100)}`, [`${dir}templates/x.yaml`]: "kind: X\n" });
  const start = Date.now();
  const r = auditFiles(tree);
  assert.ok(Date.now() - start < 10_000, `${Date.now() - start} ms`);
  assert.equal(r.summary.grade, "N/A");
  assert.match(r.unread[0].reason, /more often than/);
});

test("helm: a library chart gives templates and installs nothing itself", () => {
  const library = (type: string) => around(tgz(files(lb, { "chart/Chart.yaml": `apiVersion: v2\nname: notes-mcp\nversion: 0.1.0\ntype: ${type}\n` })));
  assert.deepEqual(checks(auditFiles(library("application"))), OPEN);
  assert.deepEqual(auditFiles(library("library")).findings, []);
});
