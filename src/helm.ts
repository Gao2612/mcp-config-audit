import crypto from "node:crypto";
import path from "node:path";
import { append } from "./append.js";
import { type Dict, fitsVersion, fromPlain, overlay, type Part, type Rendered, Templates, UNKNOWN, type Value } from "./gotemplate.js";
import { type KubeObject, kubeObjects } from "./kubernetes.js";
import { get, items, makeDoc, parseYaml, str, type TextDoc, type TNode } from "./tree.js";
import type { SkippedFile } from "./types.js";

const MAX_FILES = 2000;
const MAX_CHARTS = 100;
/** Charts within charts, each counted as often as it is used. */
const MAX_USES = 300;
/** In how many ways a chart is filled in when it holds several charts of one name. */
const MAX_WAYS = 8;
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
  /** What it calls itself. */
  own: string;
  version: string | undefined;
  /** What it is called in the values of the chart around it. */
  name: string;
  about: TNode | undefined;
  /** What it says about the charts inside it. */
  wanted: TNode[];
  values: Value;
  templates: { file: string; text: string }[];
  parts: Chart[];
  /** Others of the same name in the same folder. Helm goes through them in no fixed order, and the one it takes wins. */
  rivals: Chart[];
  /** How many charts it stands for, with all that is in it. */
  uses: number;
  /** Something in it is about MCP. */
  mcp: boolean;
  /** What it says, whatever it is packed in. */
  print: string;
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

export interface ChartObjects {
  /** What the chart makes with its default values, once for every way to choose between charts of one name. */
  ways: KubeObject[][];
  /** Folders and archives of one name: where the first one is, by where the other is. */
  rivals: Map<string, string>;
}

/** The Kubernetes objects that a chart makes with its default values. */
export function chartObjects(dir: string, read: Reader, unread: SkippedFile[]): ChartObjects {
  const budget = { files: MAX_FILES, charts: MAX_CHARTS, text: MAX_TEXT };
  const chart = load(dir, read, budget, 0);
  const rivals = new Map<string, string>();
  if (!chart || !chart.mcp) return { ways: [], rivals };
  const said = new Set<string>();
  const report = (file: string, reason: string): void => {
    const known = `${file}|${reason}`;
    if (!said.has(known)) unread.push({ file: read.relative(file), reason });
    said.add(known);
  };
  const visit = (c: Chart): void => {
    for (const m of c.missed) report(m.file, m.reason);
    for (const part of c.parts) {
      visit(part);
      for (const other of part.rivals) {
        rivals.set(read.relative(other.dir), read.relative(part.dir));
        visit(other);
      }
    }
  };
  visit(chart);
  const all = ways(chart, (c) => report(c.dir.replace(/!$/, ""), "more charts of the same name than are read"));
  return { ways: all.map((c) => fillIn(c, read, report)), rivals };
}

/** The chart with one of each name in it, until every one had its turn. */
function ways(chart: Chart, leftOut: (c: Chart) => void): Chart[] {
  const options = chart.parts.map((part) => {
    const all = [part, ...part.rivals].flatMap((c) => ways(c, leftOut));
    all.slice(MAX_WAYS).forEach(leftOut);
    return all.slice(0, MAX_WAYS);
  });
  return Array.from({ length: Math.max(1, ...options.map((o) => o.length)) }, (_, i) => ({ ...chart, parts: options.map((o) => o[Math.min(i, o.length - 1)]) }));
}

function fillIn(chart: Chart, read: Reader, report: (file: string, reason: string) => void): KubeObject[] {
  const engine = new Templates();
  const files: { file: string; chart: Chart; data: Value; parts: Part[] }[] = [];
  const failed = (file: string, e: unknown): void => {
    report(file, `the template could not be filled in: ${e instanceof Error ? e.message.split("\n")[0].replace(/[^\x20-\x7e]/g, "?").slice(0, 200) : "unknown error"}`);
  };
  const known = new Map<string, Part[]>();
  const plan = (c: Chart, given: Value, globals: Value, inside: string): void => {
    const values = overlay(c.values, given);
    const all = new Map(asDict(values));
    all.set("global", overlay(all.get("global") ?? new Map(), globals));
    for (const part of c.parts) all.set(part.name, overlay(part.values, all.get(part.name)));
    const base = `${inside}${c.name}`;
    // What a part defines can be replaced by the chart around it, which is read after it.
    for (const part of c.parts) if (isOn(c, part, all)) plan(part, all.get(part.name), all.get("global"), `${base}/charts/`);
    // A library chart is there for what its files define, and those start with `_`.
    const library = str(get(c.about, "type")) === "library";
    for (const t of c.templates) {
      if (library && !path.basename(t.file).startsWith("_")) continue;
      try {
        const parts = known.get(t.file) ?? engine.read(t.text);
        known.set(t.file, parts);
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
      const { name, own } = f.chart;
      append(out, kubeObjects(doc, parsed.roots.map(named)).map((o) => (name === own || name.length > 200 ? o : { ...o, alias: { name, of: own } })));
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
  const found: Chart[] = [];
  // Folders first, because an archive beside one is usually where it was unpacked from.
  const inside = read.list(path.join(dir, "charts")).filter((e) => !/^[._]/.test(e.name));
  for (const e of [...inside.filter((x) => x.isDirectory()), ...inside.filter((x) => !x.isDirectory() && x.name.endsWith(".tgz"))]) {
    const at = path.join(dir, "charts", e.name);
    if (e.isDirectory()) {
      const part = load(at, read, budget, depth + 1);
      if (part) found.push(part);
      continue;
    }
    if (read.excluded(at)) continue;
    const problem = budget.charts > 0 && depth < 5 ? read.open(at) : "more charts than are read";
    const part = problem === undefined ? load(`${at}!`, read, budget, depth + 1) : undefined;
    if (!part) missed.push({ file: at, reason: `the packed chart could not be read: ${problem ?? "its Chart.yaml is too large"}` });
    else found.push(part);
  }
  // Where charts of the first version say it. Helm still goes by it, whatever the version.
  const older = read.text(path.join(dir, "requirements.yaml"));
  const wanted = items(get(older === undefined ? root : parseYaml("", older).roots[0], "dependencies"));
  const parts = new Map<string, Chart>();
  let uses = 1;
  const use = (part: Chart, name: string): void => {
    const first = parts.get(name);
    if (first && [first, ...first.rivals].some((x) => x.print === part.print)) return;
    if ((uses += part.uses) > MAX_USES) {
      if (!missed.some((m) => m.file === dir)) missed.push({ file: dir, reason: "charts are used in each other more often than is followed" });
      return;
    }
    if (first) first.rivals.push({ ...part, name, rivals: [] });
    else parts.set(name, { ...part, name, rivals: [] });
  };
  // One that is not asked for is installed under its own name, any other once for every time it is asked for.
  const fits = (part: Chart, d: TNode): boolean => str(get(d, "name")) === part.name && (part.version === undefined || fitsVersion(str(get(d, "version")) ?? "", part.version) !== false);
  for (const part of found) if (!wanted.some((d) => fits(part, d))) use(part, part.name);
  for (const d of wanted) for (const part of found) if (fits(part, d)) use(part, str(get(d, "alias")) || part.name);
  const inner = [...parts.values()];
  const lines = (text: string): string => text.replace(/\r\n?/g, "\n").trimEnd();
  const print = crypto.createHash("sha256").update(
    JSON.stringify([
      root ? sorted(root) : "",
      lines(values ?? ""),
      templates.map((t) => [path.relative(dir, t.file), lines(t.text)]).sort(([x], [y]) => (x < y ? -1 : 1)),
      inner.flatMap((c) => [c, ...c.rivals]).map((c) => c.print).sort(),
      // What it reads or could not read is not compared, so it is not taken for the same.
      missed.length > 0 || templates.some((t) => /\.Files\b/.test(t.text)) ? dir : ""
    ])
  );
  const name = str(get(root, "name")) ?? path.basename(dir);
  const mcp = [name, values ?? "", ...missed.map((m) => path.basename(m.file)), ...templates.map((t) => t.text)].some((t) => /mcp/i.test(t)) || inner.some((p) => [p, ...p.rivals].some((x) => x.mcp || /mcp/i.test(x.name)));
  return { dir, name, own: name, version: str(get(root, "version")), wanted, uses: Math.min(uses, MAX_USES), mcp, about: root, values: given ? fromPlain(toPlain(given)) : new Map(), templates, parts: inner, rivals: [], print: print.digest("hex"), missed };
}

/** The same for two files that differ in order, comments and quotes only. */
function sorted(n: TNode): unknown {
  if (n.kind === "scalar") return String(n.value);
  return n.kind === "array" ? n.items.map(sorted) : n.props.map((p): [string, unknown] => [p.key, sorted(p.value)]).sort(([a], [b]) => (a < b ? -1 : 1));
}

function toPlain(n: TNode): unknown {
  if (n.kind === "scalar") return n.value;
  return n.kind === "array" ? n.items.map(toPlain) : new Map(n.props.map((p) => [p.key, toPlain(p.value)]));
}

/** `condition: database.enabled` leaves a part out when that value is false, and so do `tags` that are all off. */
function isOn(chart: Chart, part: Chart, values: Value): boolean {
  const entry = chart.wanted.find((d) => (str(get(d, "alias")) || str(get(d, "name"))) === part.name);
  const at = (path: string): Value => path.split(".").reduce<Value>((v, key) => (v instanceof Map ? v.get(key) : undefined), values);
  for (const one of (str(get(entry, "condition")) ?? "").split(",")) {
    const v = at(one.trim());
    if (typeof v === "boolean") return v;
  }
  const tags = items(get(entry, "tags")).map((t) => at(`tags.${str(t)}`)).filter((v) => typeof v === "boolean");
  return tags.length === 0 || tags.includes(true);
}

/** The names that `helm template` uses where the one who installs it has not said anything. */
function root(c: Chart, values: Value, base: string, template: string, read: Reader): Value {
  const about = c.about ? fromPlain(toPlain(c.about)) : new Map();
  asDict(about).set("name", c.name);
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
