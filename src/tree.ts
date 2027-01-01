import { append } from "./append.js";
import { parseTree, printParseErrorCode, type Node as JsonNode, type ParseError } from "jsonc-parser";
import { isAlias, isMap, isScalar, isSeq, type Document, type Node } from "yaml";
import type { Loc } from "./types.js";
import { aliases, MAX_DEPTH, nameOf, readDocuments } from "./yaml.js";

/** One tree for JSON and YAML, so every extractor and rule works on both. */
export type TNode =
  | { kind: "object"; props: TProp[]; offset: number; path: string }
  | { kind: "array"; items: TNode[]; offset: number; path: string }
  | { kind: "scalar"; value: string | number | boolean | null; offset: number; path: string };

export interface TProp {
  key: string;
  offset: number;
  value: TNode;
}

/** Lines and columns that come before the text, when it is part of a larger file. */
export interface Origin {
  line: number;
  column: number;
}

export interface TextDoc {
  file: string;
  origin?: Origin | undefined;
  text: string;
  lineStarts: number[];
  /** The template that the text was made from. Positions are given in there. */
  source?: { doc: TextDoc; at: (offset: number) => number };
  /** Offsets where the template leaves something out that is not known here. */
  gaps?: number[];
}

export interface ParsedDoc {
  doc: TextDoc;
  roots: TNode[];
  /** Set when the file is not valid; `roots` then holds what could be recovered. */
  error: string | undefined;
}

/** A small file can expand to a huge one through YAML aliases. */
const MAX_NODES = 300_000;

export function makeDoc(file: string, text: string, origin?: Origin): TextDoc {
  const lineStarts = [0];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) lineStarts.push(i + 1);
  return { file, text, lineStarts, origin };
}

export function locAt(doc: TextDoc, offset: number, path: string): Loc {
  if (doc.source) return locAt(doc.source.doc, doc.source.at(offset), path);
  let lo = 0;
  let hi = doc.lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (doc.lineStarts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return { file: doc.file, line: lo + 1 + (doc.origin?.line ?? 0), column: offset - doc.lineStarts[lo] + 1 + (doc.origin?.column ?? 0), path };
}

export function locOf(doc: TextDoc, node: TNode): Loc {
  return locAt(doc, node.offset, node.path);
}

function childPath(parent: string, key: string): string {
  const safe = /^[\w$@/-]+$/.test(key) ? key : JSON.stringify(key);
  return parent === "" ? safe : `${parent}.${safe}`;
}

export function parseJson(file: string, text: string, origin?: Origin): ParsedDoc {
  const doc = makeDoc(file, text, origin);
  const errors: ParseError[] = [];
  const bom = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  try {
    const root = parseTree(bom ? ` ${text.slice(1)}` : text, errors, { allowTrailingComma: true });
    const error =
      errors.length > 0
        ? `not valid JSON at line ${locAt(doc, errors[0].offset, "").line} (${printParseErrorCode(errors[0].error)})`
        : undefined;
    return { doc, roots: root ? [fromJson(root, "", { n: 0 }, 0)] : [], error };
  } catch (e) {
    return { doc, roots: [], error: describeFailure(e) };
  }
}

function describeFailure(e: unknown): string {
  return e instanceof RangeError ? "nested too deeply to read" : e instanceof Error ? e.message.split("\n")[0] : String(e);
}

function countNode(budget: { n: number }): void {
  if (++budget.n > MAX_NODES) throw new Error("expands to too many values to read");
}

function fromJson(node: JsonNode, path: string, budget: { n: number }, depth: number): TNode {
  countNode(budget);
  if (depth > MAX_DEPTH) throw new RangeError("depth");
  if (node.type === "object") {
    const props: TProp[] = [];
    for (const p of node.children ?? []) {
      const [k, v] = p.children ?? [];
      if (!k || !v) continue;
      const key = String(k.value);
      props.push({ key, offset: k.offset, value: fromJson(v, childPath(path, key), budget, depth + 1) });
    }
    return { kind: "object", props, offset: node.offset, path };
  }
  if (node.type === "array") {
    return {
      kind: "array",
      items: (node.children ?? []).map((c, i) => fromJson(c, `${path}[${i}]`, budget, depth + 1)),
      offset: node.offset,
      path
    };
  }
  return { kind: "scalar", value: node.value ?? null, offset: node.offset, path };
}

export function parseYaml(file: string, text: string, origin?: Origin): ParsedDoc {
  const doc = makeDoc(file, text, origin);
  try {
    const docs = readDocuments(text);
    const bad = docs.find((d) => d.errors.length > 0)?.errors[0];
    const budget = { n: 0 };
    const roots = docs.filter((d) => d.contents).map((d) => fromYaml(d.contents, "", 0, { doc: d, text }, budget, 0));
    const at = bad && locAt({ ...doc, origin: undefined }, Math.max(0, bad.pos[0]), "");
    return { doc, roots, error: bad && at ? `not valid YAML: ${bad.message.split("\n")[0]} at line ${at.line}, column ${at.column}` : undefined };
  } catch (e) {
    return { doc, roots: [], error: describeFailure(e) };
  }
}

interface Source {
  doc: Document.Parsed;
  text: string;
  aliases?: Map<Node, Node>;
}

function fromYaml(node: unknown, path: string, fallback: number, doc: Source, budget: { n: number }, depth: number): TNode {
  countNode(budget);
  if (depth > MAX_DEPTH) throw new RangeError("depth");
  if (isAlias(node)) return fromYaml((doc.aliases ??= aliases(doc.doc)).get(node), path, node.range?.[0] ?? fallback, doc, budget, depth + 1);
  if (isMap(node)) {
    const offset = node.range?.[0] ?? fallback;
    const merged: TProp[] = [];
    const own: TProp[] = [];
    for (const pair of node.items) {
      const key = isScalar(pair.key) ? String(pair.key.value) : nameOf(pair.key, doc.text);
      const at = isScalar(pair.key) ? (pair.key.range?.[0] ?? offset) : offset;
      if (key === "<<") {
        const m = fromYaml(pair.value, path, at, doc, budget, depth + 1);
        for (const src of m.kind === "array" ? m.items : [m]) if (src.kind === "object") append(merged, src.props);
      } else {
        own.push({ key, offset: at, value: fromYaml(pair.value, childPath(path, key), at, doc, budget, depth + 1) });
      }
    }
    return { kind: "object", props: [...merged, ...own], offset, path };
  }
  if (isSeq(node)) {
    const offset = node.range?.[0] ?? fallback;
    return {
      kind: "array",
      items: node.items.map((c, i) => fromYaml(c, `${path}[${i}]`, offset, doc, budget, depth + 1)),
      offset,
      path
    };
  }
  if (isScalar(node)) {
    const v = node.value;
    // Keep `0.0.0.0:80`, dates and big numbers as they were written.
    const value =
      typeof v === "string" || typeof v === "boolean" || v === null
        ? v
        : typeof v === "number"
          ? v
          : String((node as { source?: string }).source ?? v);
    return { kind: "scalar", value, offset: node.range?.[0] ?? fallback, path };
  }
  return { kind: "scalar", value: null, offset: fallback, path };
}

/** The value a parser would use: the last one, when a key is repeated. */
export function get(node: TNode | undefined, ...keys: string[]): TNode | undefined {
  if (node?.kind !== "object") return undefined;
  for (const key of keys) {
    for (let i = node.props.length - 1; i >= 0; i--) if (node.props[i].key === key) return node.props[i].value;
  }
  return undefined;
}

export function str(node: TNode | undefined): string | undefined {
  if (node?.kind !== "scalar" || node.value === null) return undefined;
  return String(node.value);
}

export function bool(node: TNode | undefined): boolean | undefined {
  if (node?.kind !== "scalar") return undefined;
  return typeof node.value === "boolean" ? node.value : undefined;
}

export function items(node: TNode | undefined): TNode[] {
  return node?.kind === "array" ? node.items : [];
}

export function props(node: TNode | undefined): TProp[] {
  return node?.kind === "object" ? node.props : [];
}
