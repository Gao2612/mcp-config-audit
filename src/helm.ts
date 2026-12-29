import path from "node:path";
import { append } from "./append.js";
import { type Dict, fromPlain, overlay, type Part, type Rendered, Templates, UNKNOWN, type Value } from "./gotemplate.js";
import { type KubeObject, kubeObjects } from "./kubernetes.js";
import { get, items, makeDoc, parseYaml, str, type TextDoc, type TNode } from "./tree.js";
import type { SkippedFile } from "./types.js";

const MAX_FILES = 2000;
const MAX_CHARTS = 100;
/** Text of all templates of a chart together. */
const MAX_TEXT = 24 * 1024 * 1024;
const WHOLE_LINE = new RegExp(`^([ \\t]*)${UNKNOWN}[ \\t]*$`, "gm");

/** What reading a chart needs from the audit: the text of a file that may be read, and the names in a folder. */
export interface Reader {
  text(file: string): string | undefined;
  list(dir: string): { name: string; isDirectory(): boolean }[];
  /** Makes the files of a packed chart readable below `<file>!`, or says why not. */
  open(file: string): string | undefined;
  relative(file: string): string;
  excluded(file: string): boolean;
}

interface Chart {
  dir: string;
  /** What it is called in the values of the chart around it. */
  name: string;
  version: string | undefined;
  about: TNode | undefined;
  values: Value;
  templates: { file: string; text: string }[];
  parts: Chart[];
  /** Files that belong to it and could not be read. */
  missed: { file: string; reason: string }[];
}

/** The folder of the chart that a file is a template of. */
export function chartOf(file: string, charts: Set<string>): string | undefined {
  for (let dir = path.dirname(file), below = path.basename(file); ; below = path.basename(dir), dir = path.dirname(dir)) {
    if (below === "templates" && charts.has(dir)) return dir;
    if (path.dirname(dir) === dir) return undefined;
  }
}

/** Charts that are not a part of another one. */
export function outerCharts(charts: Set<string>): string[] {
  return [...charts].filter((dir) => !(path.basename(path.dirname(dir)) === "charts" && charts.has(path.dirname(path.dirname(dir)))));
}

/** The Kubernetes objects that a chart makes with its default values. */
export function chartObjects(dir: string, read: Reader, unread: SkippedFile[]): KubeObject[] {
  const budget = { files: MAX_FILES, charts: MAX_CHARTS, text: MAX_TEXT };
  const chart = load(dir, read, budget, 0);
  if (!chart || !mentionsMcp(chart, read)) return [];
  const report = (c: Chart): void => {
    for (const m of c.missed) unread.push({ file: read.relative(m.file), reason: m.reason });
    c.parts.forEach(report);
  };
  report(chart);
  const engine = new Templates();
  const files: { file: string; chart: Chart; data: Value; parts: Part[] }[] = [];
  const failed = (file: string, e: unknown): void => {
    unread.push({ file: read.relative(file), reason: `the template could not be filled in: ${e instanceof Error ? e.message.split("\n")[0].replace(/[^\x20-\x7e]/g, "?").slice(0, 200) : "unknown error"}` });
  };
  const plan = (c: Chart, given: Value, globals: Value, inside: string): void => {
    const values = overlay(c.values, given);
    const all = new Map(asDict(values));
    all.set("global", overlay(all.get("global") ?? new Map(), globals));
    for (const part of c.parts) all.set(part.name, overlay(part.values, all.get(part.name)));
    const base = `${inside}${c.name}`;
    // What a part defines can be replaced by the chart around it, which is read after it.
    for (const part of c.parts) if (isOn(c.about, part, all)) plan(part, all.get(part.name), all.get("global"), `${base}/charts/`);
    for (const t of c.templates) {
      try {
        const parts = engine.read(t.text);
        const name = `${base}/templates/${path.relative(path.join(c.dir, "templates"), t.file).split(path.sep).join("/")}`;
        engine.defined.set(name, parts);
        if (!/^_|\.tpl$|\.txt$/i.test(path.basename(t.file))) files.push({ file: t.file, chart: c, data: root(c, all, base, name, read), parts });
      } catch (e) {
        failed(t.file, e);
      }
    }
  };
  plan(chart, undefined, undefined, "");
  const out: KubeObject[] = [];
  for (const f of files) {
    const text = f.chart.templates.find((t) => t.file === f.file)?.text ?? "";
    try {
      const filled = engine.render(f.parts, f.data);
      // A line that is not known may stand for a whole block, such as the labels that a library chart makes.
      const known = filled.text.replace(WHOLE_LINE, (line: string, space: string, at: number) => {
        filled.gaps.push(at);
        return " ".repeat(line.length);
      });
      // A library chart that is not in the folder can also make the whole object.
      if (filled.text !== known && !/^kind:/m.test(known)) throw new Error("it uses a template that is not here");
      if (!/\bkind\b/.test(known)) continue;
      const parsed = parseYaml(read.relative(f.file), known);
      if (parsed.error) throw new Error(parsed.error);
      const doc = placed(parsed.doc, filled, makeDoc(read.relative(f.file), text));
      append(out, kubeObjects(doc, parsed.roots.map(named)));
    } catch (e) {
      failed(f.file, e);
    }
  }
  return out;
}

function asDict(v: Value): Dict {
  return v instanceof Map ? v : new Map();
}

function load(dir: string, read: Reader, budget: { files: number; charts: number; text: number }, depth: number): Chart | undefined {
  if (--budget.charts < 0 || depth > 5) return undefined;
  const about = read.text(path.join(dir, "Chart.yaml"));
  if (about === undefined) return undefined;
  const [root] = parseYaml("", about).roots;
  const missed: Chart["missed"] = [];
  const have = read.list(dir).some((e) => e.name === "values.yaml");
  const values = read.text(path.join(dir, "values.yaml"));
  const parsed = values === undefined ? undefined : parseYaml("values.yaml", values);
  const given = parsed?.roots[0];
  if (have && (!parsed || parsed.error)) missed.push({ file: path.join(dir, "values.yaml"), reason: parsed?.error ?? "too large, or could not be opened" });
  const templates: Chart["templates"] = [];
  const visit = (folder: string, level: number): void => {
    for (const e of read.list(folder)) {
      const file = path.join(folder, e.name);
      if (e.isDirectory()) {
        if (level < 10) visit(file, level + 1);
      } else if (/\.(?:ya?ml|tpl)$/i.test(e.name) && !read.excluded(file)) {
        const text = --budget.files >= 0 && budget.text > 0 ? read.text(file) : undefined;
        budget.text -= text?.length ?? 0;
        if (text !== undefined) templates.push({ file, text });
        else missed.push({ file, reason: "too large, too many, or could not be opened" });
      }
    }
  };
  visit(path.join(dir, "templates"), 0);
  const parts: Chart[] = [];
  // Folders first, because an archive beside one is usually where it was unpacked from.
  const inside = read.list(path.join(dir, "charts")).filter((e) => !/^[._]/.test(e.name));
  for (const e of [...inside.filter((x) => x.isDirectory()), ...inside.filter((x) => !x.isDirectory() && x.name.endsWith(".tgz"))]) {
    const at = path.join(dir, "charts", e.name);
    if (e.isDirectory()) {
      const part = load(at, read, budget, depth + 1);
      if (part) parts.push(part);
      continue;
    }
    if (read.excluded(at)) continue;
    const problem = budget.charts > 0 && depth < 5 ? read.open(at) : "more charts than are read";
    const part = problem === undefined ? load(`${at}!`, read, budget, depth + 1) : undefined;
    if (!part) missed.push({ file: at, reason: `the packed chart could not be read: ${problem ?? "its Chart.yaml is too large"}` });
    else if (!parts.some((p) => p.name === part.name && p.version === part.version)) parts.push(part);
  }
  // The same part can be used twice under two names; what counts is what the first one is called.
  for (const p of parts) {
    const entry = items(get(root, "dependencies")).find((d) => str(get(d, "name")) === p.name);
    p.name = str(get(entry, "alias")) ?? p.name;
  }
  return { dir, name: str(get(root, "name")) ?? path.basename(dir), version: str(get(root, "version")), about: root, values: given ? fromPlain(toPlain(given)) : new Map(), templates, parts, missed };
}

function toPlain(n: TNode): unknown {
  if (n.kind === "scalar") return n.value;
  return n.kind === "array" ? n.items.map(toPlain) : new Map(n.props.map((p) => [p.key, toPlain(p.value)]));
}

function mentionsMcp(c: Chart, read: Reader): boolean {
  return /mcp/i.test(c.name) || c.missed.some((m) => /mcp/i.test(path.basename(m.file))) || c.templates.some((t) => /mcp/i.test(t.text)) || /mcp/i.test(read.text(path.join(c.dir, "values.yaml")) ?? "") || c.parts.some((p) => mentionsMcp(p, read));
}

/** `condition: database.enabled` leaves a part out when that value is false. */
function isOn(about: TNode | undefined, part: Chart, values: Value): boolean {
  const entry = items(get(about, "dependencies")).find((d) => (str(get(d, "alias")) ?? str(get(d, "name"))) === part.name);
  for (const one of (str(get(entry, "condition")) ?? "").split(",")) {
    let v = values;
    for (const key of one.trim().split(".")) v = v instanceof Map ? v.get(key) : undefined;
    if (typeof v === "boolean") return v;
  }
  return true;
}

/** The names that `helm template` uses where the one who installs it has not said anything. */
function root(c: Chart, values: Value, base: string, template: string, read: Reader): Value {
  const about = c.about ? fromPlain(toPlain(c.about)) : new Map();
  const chart: Dict = new Map([...asDict(about)].map(([k, v]) => [k === "apiVersion" ? "APIVersion" : k[0]?.toUpperCase() + k.slice(1), v]));
  const later = (): Value => UNKNOWN;
  const file = (name: Value): Value => {
    const at = path.join(c.dir, String(name));
    return at.startsWith(c.dir + path.sep) ? (read.text(at) ?? "") : "";
  };
  // What every cluster has. Anything else is an extension.
  const has = (api: Value): Value => /^(?:v1|apps\/v1|batch\/v1|policy\/v1|autoscaling\/v[12]|(?:networking|rbac\.authorization|storage|apiextensions|admissionregistration|scheduling|coordination|discovery)\.k8s\.io\/v1)(?:\/\w+)?$/.test(String(api));
  return new Map<string, Value>([
    ["Values", values],
    ["Chart", chart],
    ["Release", new Map<string, Value>([["Name", "release-name"], ["Namespace", "default"], ["Service", "Helm"], ["IsInstall", true], ["IsUpgrade", false], ["Revision", 1]])],
    ["Capabilities", new Map<string, Value>([["APIVersions", new Map<string, Value>([["Has", has]])], ["KubeVersion", new Map<string, Value>([["Version", "v1.34.0"], ["GitVersion", "v1.34.0"], ["Major", "1"], ["Minor", "34"]])]])],
    ["Template", new Map([["Name", template], ["BasePath", `${base}/templates`]])],
    ["Files", new Map<string, Value>([["Get", file], ...["GetBytes", "Glob", "Lines", "AsConfig", "AsSecrets"].map((k): [string, Value] => [k, later])])],
    ["Subcharts", UNKNOWN]
  ]);
}

/** Positions in the template instead of the text it was filled in to. */
function placed(doc: TextDoc, filled: Rendered, source: TextDoc): TextDoc {
  const { pieces } = filled;
  const at = (offset: number): number => {
    let lo = 0;
    let hi = pieces.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (pieces[mid].out <= offset) lo = mid;
      else hi = mid - 1;
    }
    const p = pieces[lo];
    return p === undefined ? 0 : p.exact ? p.source + offset - p.out : p.source;
  };
  return { ...doc, source: { doc: source, at }, gaps: filled.gaps };
}

/** What is not known reads like a variable that is filled in later. */
function named(n: TNode): TNode {
  const text = (s: string): string => s.replaceAll(UNKNOWN, "${set-at-install}");
  if (n.kind === "scalar") return typeof n.value === "string" ? { ...n, value: text(n.value) } : n;
  if (n.kind === "array") return { ...n, items: n.items.map(named) };
  return { ...n, props: n.props.map((p) => ({ ...p, key: text(p.key), value: named(p.value) })) };
}
