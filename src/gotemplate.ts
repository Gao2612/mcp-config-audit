import { append } from "./append.js";
import path from "node:path";
import { parse, stringify } from "yaml";

/**
 * Fills in the Go templates of a Helm chart, as `helm template` does with the default values.
 * Nothing of the chart is run: the functions are the ones below, and what they cannot know is UNKNOWN.
 */

/** Stands for a value, or a part of one, that is only known when the chart is installed. */
export const UNKNOWN = "\ue000";

export type Value = string | number | boolean | null | undefined | Value[] | Dict | Method;
export type Dict = Map<string, Value>;
type Method = (...args: Value[]) => Value;

type Operand =
  | { is: "value"; value: Value; path: string[] }
  | { is: "dot"; path: string[] }
  | { is: "variable"; name: string; path: string[] }
  | { is: "function"; name: string }
  | { is: "pipeline"; pipeline: Pipeline; path: string[] };

interface Pipeline {
  names: string[];
  declares: boolean;
  commands: Operand[][];
}

interface Block {
  is: "if" | "with" | "range";
  pipeline: Pipeline;
  body: Part[];
  otherwise: Part[];
  at: number;
}

export type Part =
  | { is: "text"; text: string; at: number }
  | { is: "print"; pipeline: Pipeline; at: number }
  | Block
  | { is: "template"; name: string; pipeline: Pipeline | undefined; at: number }
  | { is: "jump"; to: "break" | "continue"; at: number };

/** Where each piece of the output comes from. `exact` is false for what a pipeline printed. */
export interface Piece {
  out: number;
  source: number;
  exact: boolean;
}

export interface Rendered {
  text: string;
  pieces: Piece[];
  /** Where something was left out because its condition is not known. */
  gaps: number[];
}

const MAX_STEPS = 400_000;
const MAX_CHARS = 8 * 1024 * 1024;
const MAX_DEPTH = 60;
/** In one action. */
const MAX_TOKENS = 20_000;

class TooMuch extends Error {
  constructor() {
    super("takes too much work to fill in");
  }
}

class Scope {
  private readonly own = new Map<string, Value>();
  constructor(private readonly parent?: Scope) {}

  declare(name: string, value: Value): void {
    this.own.set(name, value);
  }

  assign(name: string, value: Value): void {
    for (let s: Scope | undefined = this; s; s = s.parent) {
      if (s.own.has(name)) {
        s.own.set(name, value);
        return;
      }
    }
  }

  get(name: string): Value {
    for (let s: Scope | undefined = this; s; s = s.parent) if (s.own.has(name)) return s.own.get(name);
    return UNKNOWN;
  }
}

class Output {
  text = "";
  readonly pieces: Piece[] = [];
  readonly gaps: number[] = [];

  write(text: string, source: number, exact: boolean): void {
    if (text === "") return;
    this.pieces.push({ out: this.text.length, source, exact });
    this.text += text;
  }
}

const KEYWORD = /^(if|with|range|else|end|define|block|template|break|continue)\b/;

interface Token {
  is: "word" | "field" | "variable" | "string" | "number" | "sign";
  text: string;
  /** Written right behind the one before, so `(x).y` is a field and `(x) .y` are two arguments. */
  joined: boolean;
}

function tokenize(code: string): Token[] {
  const out: Token[] = [];
  const re = /(\s+)|("(?:[^"\\\n]|\\.)*"|`[^`]*`|'(?:[^'\\\n]|\\.)+')|(\$\w*(?:\.\w+)*)|((?:\.[A-Za-z_]\w*)+|\.)|([+-]?(?:0[xX][\da-fA-F]+(?:[pP][+-]?\d+)?|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))|([A-Za-z_]\w*)|(:=|[=|(),])/y;
  let joined = false;
  for (let i = 0; i < code.length; i = re.lastIndex) {
    re.lastIndex = i;
    const m = re.exec(code);
    if (!m) throw new Error(`cannot read "${code.slice(i, i + 20)}"`);
    if (m[1] === undefined) {
      const is = m[2] !== undefined ? "string" : m[3] !== undefined ? "variable" : m[4] !== undefined ? "field" : m[5] !== undefined ? "number" : m[6] !== undefined ? "word" : "sign";
      out.push({ is, text: m[0], joined });
      if (out.length > MAX_TOKENS) throw new TooMuch();
    }
    joined = m[1] === undefined;
  }
  return out;
}

function literal(text: string): string {
  if (text.startsWith("`")) return text.slice(1, -1);
  const plain: Record<string, string> = { n: "\n", t: "\t", r: "\r", a: "\u0007", b: "\b", f: "\f", v: "\v" };
  return text.slice(1, -1).replace(/\\(?:x([\da-fA-F]{2})|u([\da-fA-F]{4})|U([\da-fA-F]{8})|(.))/g, (_, x?: string, u?: string, U?: string, c?: string) => {
    if (c !== undefined) return plain[c] ?? c;
    const code = parseInt(x ?? u ?? U ?? "0", 16);
    return code <= 0x10ffff ? String.fromCodePoint(code) : "";
  });
}

function toNumber(text: string): number {
  // `0x1p20` is 1 with twenty noughts in binary.
  const [digits, power] = text.split(/[pP]/);
  return power === undefined ? Number(text) : Number(digits) * 2 ** Math.min(Number(power), 1000);
}

function readPipeline(tokens: Token[]): Pipeline {
  let i = 0;
  const pipeline = (depth: number): Pipeline => {
    if (depth > MAX_DEPTH) throw new Error("nested too deeply");
    const names: string[] = [];
    let declares = false;
    const start = i;
    while (tokens[i]?.is === "variable") {
      names.push(tokens[i++].text);
      if (tokens[i]?.text === "," && tokens[i].is === "sign") i++;
      else break;
    }
    if (names.length > 0 && tokens[i]?.is === "sign" && (tokens[i].text === ":=" || tokens[i].text === "=")) declares = tokens[i++].text === ":=";
    else {
      names.length = 0;
      i = start;
    }
    const commands: Operand[][] = [[]];
    for (; i < tokens.length; ) {
      const t = tokens[i++];
      const here = commands[commands.length - 1];
      if (t.is === "sign") {
        if (t.text === "|") commands.push([]);
        else if (t.text === ")" && depth > 0) {
          i--;
          break;
        } else if (t.text === "(") {
          const inner = pipeline(depth + 1);
          if (tokens[i++]?.text !== ")") throw new Error("a bracket is not closed");
          here.push({ is: "pipeline", pipeline: inner, path: fields() });
        } else throw new Error(`did not expect "${t.text}"`);
      } else if (t.is === "field") here.push({ is: "dot", path: t.text.split(".").filter((x) => x !== "") });
      else if (t.is === "variable") {
        const [name, ...path] = t.text.split(".");
        here.push({ is: "variable", name, path });
      } else if (t.is === "string") here.push({ is: "value", value: t.text.startsWith("'") ? literal(t.text).codePointAt(0) : literal(t.text), path: [] });
      else if (t.is === "number") here.push({ is: "value", value: toNumber(t.text), path: [] });
      else if (/^(?:true|false|nil)$/.test(t.text)) here.push({ is: "value", value: t.text === "nil" ? undefined : t.text === "true", path: [] });
      else here.push({ is: "function", name: t.text });
    }
    if (commands.some((c) => c.length === 0)) throw new Error("a value is missing");
    return { names, declares, commands };
  };
  const fields = (): string[] => (tokens[i]?.is === "field" && tokens[i].joined && tokens[i].text !== "." ? tokens[i++].text.split(".").filter((x) => x !== "") : []);
  const out = pipeline(0);
  if (i < tokens.length) throw new Error(`did not expect "${tokens[i].text}"`);
  return out;
}

interface Open {
  is: "file" | "if" | "with" | "range" | "define";
  parts: Part[];
  /** An `else if` closes together with the `if` it belongs to. */
  chained: boolean;
  hasElse: boolean;
}

/** Where the `}}` is that ends an action. One inside a string does not. Every character is looked at once. */
function endOfAction(source: string, from: number): number {
  for (let i = from; i < source.length; i++) {
    const c = source[i];
    if (c === "}" && source[i + 1] === "}") return i;
    if (c !== '"' && c !== "'" && c !== "`") continue;
    for (i++; i < source.length && source[i] !== c; i++) {
      if (c === "`") continue;
      if (source[i] === "\\") i++;
      if (source[i] === "\n") throw new Error("a string is not closed");
    }
    if (i >= source.length) throw new Error("a string is not closed");
  }
  throw new Error("an action is not closed");
}

/** Splits a template file into its parts, and puts what it defines into `defined`. */
function readTemplate(source: string, defined: Map<string, Part[]>, step: () => void): Part[] {
  const file: Part[] = [];
  const stack: Open[] = [{ is: "file", parts: file, chained: false, hasElse: false }];
  let pos = 0;
  let trimNext = false;
  const text = (end: number, trimEnd: boolean): void => {
    let from = pos;
    let to = end;
    if (trimNext) while (from < to && /\s/.test(source[from])) from++;
    if (trimEnd) while (to > from && /\s/.test(source[to - 1])) to--;
    if (to > from) stack[stack.length - 1].parts.push({ is: "text", text: source.slice(from, to), at: from });
  };
  for (let at = source.indexOf("{{"); at >= 0; at = source.indexOf("{{", pos)) {
    step();
    const trimBefore = /^\{\{-\s/.test(source.slice(at, at + 4));
    text(at, trimBefore);
    let i = at + (trimBefore ? 3 : 2);
    const comment = /^\s*\/\*/.exec(source.slice(i, i + 200));
    if (comment) {
      const end = source.indexOf("*/", i + comment[0].length);
      if (end < 0) throw new Error("a comment is not closed");
      i = end + 2;
    }
    const start = i;
    const close = endOfAction(source, i);
    pos = close + 2;
    trimNext = /\s-$/.test(source.slice(Math.max(start, close - 2), close)) || (comment !== null && /^\s*-$/.test(source.slice(start, close)));
    if (comment) continue;
    const code = source.slice(start, close - (trimNext ? 1 : 0)).trim();
    if (code === "") throw new Error("an action is empty");
    let word = KEYWORD.exec(code)?.[1];
    let rest = word ? code.slice(word.length).trim() : code;
    const top = stack[stack.length - 1];
    if (word === "else") {
      if (!/^(?:if|with|range)$/.test(top.is) || top.hasElse) throw new Error("an else has no if");
      const owner = stack[stack.length - 2].parts.at(-1) as Block;
      top.hasElse = true;
      top.parts = owner.otherwise;
      const again = /^(if|with)\b/.exec(rest);
      if (!again) {
        if (rest !== "") throw new Error("an else has more behind it");
        continue;
      }
      word = again[1];
      rest = rest.slice(word.length).trim();
      stack.push({ is: word as "if", parts: [], chained: true, hasElse: false });
    } else if (word === "end") {
      for (;;) {
        if (stack.length === 1) throw new Error("an end has nothing to close");
        if (!(stack.pop() as Open).chained) break;
      }
      continue;
    } else if (word === "define") {
      const name = tokenize(rest)[0];
      if (name?.is !== "string") throw new Error("a definition has no name");
      const body: Part[] = [];
      defined.set(literal(name.text), body);
      stack.push({ is: "define", parts: body, chained: false, hasElse: false });
      continue;
    } else if (word === "if" || word === "with" || word === "range") stack.push({ is: word, parts: [], chained: false, hasElse: false });
    if (word === "if" || word === "with" || word === "range") {
      if (stack.length > 200) throw new Error("nested too deeply");
      const own = stack[stack.length - 1];
      const part: Part = { is: word, pipeline: readPipeline(tokenize(rest)), body: own.parts, otherwise: [], at };
      stack[stack.length - 2].parts.push(part);
    } else if (word === "template" || word === "block") {
      const [name, ...args] = tokenize(rest);
      if (name?.is !== "string") throw new Error("a template has no name");
      top.parts.push({ is: "template", name: literal(name.text), pipeline: args.length > 0 ? readPipeline(args) : undefined, at });
      if (word === "block") {
        const body: Part[] = [];
        if (!defined.has(literal(name.text))) defined.set(literal(name.text), body);
        stack.push({ is: "define", parts: body, chained: false, hasElse: false });
      }
    } else if (word === "break" || word === "continue") top.parts.push({ is: "jump", to: word, at });
    else top.parts.push({ is: "print", pipeline: readPipeline(tokenize(rest)), at });
  }
  text(source.length, false);
  if (stack.length > 1) throw new Error("a block is not closed");
  return file;
}

/** `undefined` when it is not known. */
function truth(v: Value): boolean | undefined {
  if (v === UNKNOWN) return undefined;
  if (v instanceof Map) return v.size > 0;
  if (Array.isArray(v)) return v.length > 0;
  return Boolean(v);
}

const unsure = (v: Value): boolean => typeof v === "string" && v.includes(UNKNOWN);

function show(v: Value): string {
  if (v === undefined || v === null) return "";
  return typeof v === "object" || typeof v === "function" ? UNKNOWN : String(v);
}

function field(v: Value, path: string[]): Value {
  for (const key of path) {
    if (v === UNKNOWN) return UNKNOWN;
    if (typeof v === "function") v = v();
    v = v instanceof Map ? v.get(key) : undefined;
  }
  return v;
}

/** Plain data of a parsed YAML file. */
export function fromPlain(v: unknown, depth = 0): Value {
  if (depth > 100) return UNKNOWN;
  if (Array.isArray(v)) return v.map((x) => fromPlain(x, depth + 1));
  if (v instanceof Map) return new Map([...v].map(([k, x]) => [String(k), fromPlain(x, depth + 1)]));
  if (typeof v === "object" && v !== null) return new Map(Object.entries(v).map(([k, x]) => [k, fromPlain(x, depth + 1)]));
  return typeof v === "string" || typeof v === "number" || typeof v === "boolean" || v === null ? v : v === undefined ? undefined : String(v);
}

/** Later values win, and dictionaries are joined key by key. */
export function overlay(under: Value, over: Value, depth = 0): Value {
  if (!(under instanceof Map) || !(over instanceof Map) || depth > 100) return over === undefined ? under : over;
  const out: Dict = new Map(under);
  for (const [k, v] of over) {
    // Helm drops a key that is set to null.
    if (v === null) out.delete(k);
    else out.set(k, overlay(out.get(k), v, depth + 1));
  }
  return out;
}

const isDict = (v: Value): v is Dict => v instanceof Map;
const number = (v: Value): number => {
  const n = typeof v === "boolean" ? Number(v) : typeof v === "string" ? parseFloat(v) : typeof v === "number" ? v : 0;
  return Number.isFinite(n) ? n : 0;
};
const integer = (v: Value): number => Math.trunc(number(v));
const kind = (v: Value): string =>
  v === undefined || v === null ? "invalid" : isDict(v) ? "map" : Array.isArray(v) ? "slice" : typeof v === "boolean" ? "bool" : typeof v === "string" ? "string" : typeof v === "number" ? (Number.isInteger(v) ? "int" : "float64") : "func";
const isKind = (want: Value, v: Value): Value => (unsure(want) || v === UNKNOWN ? UNKNOWN : kind(v) === want || (typeof v === "number" && /^(?:int|int64|float64)$/.test(show(want))));

function same(a: Value, b: Value): Value {
  if (unsure(a) || unsure(b)) return UNKNOWN;
  if (typeof a === "object" && a !== null && typeof b === "object" && b !== null) return UNKNOWN;
  return (a ?? undefined) === (b ?? undefined);
}

function compare(a: Value, b: Value): number | undefined {
  if (unsure(a) || unsure(b)) return undefined;
  return typeof a === "string" && typeof b === "string" ? (a < b ? -1 : a > b ? 1 : 0) : number(a) - number(b);
}

const by = (test: (n: number) => boolean): Method => (a, b) => {
  const n = compare(a, b);
  return n === undefined ? UNKNOWN : test(n);
};

/** A test on text. The answer is not known when the text is not. */
const about = (test: (part: string, whole: string) => boolean): Method => (part, whole) => (unsure(part) || unsure(whole) ? UNKNOWN : test(show(part), show(whole)));

const math = (f: (a: number, b: number) => number): Method => (...n) => {
  if (n.some(unsure)) return UNKNOWN;
  const out = n.map(number).reduce(f);
  return Number.isFinite(out) ? out : 0;
};

/** Only patterns that cannot take long, because a chart may bring any. */
function pattern(re: Value): RegExp | undefined {
  const text = show(re);
  if (unsure(text) || text.length > 100 || /[()]/.test(text.replace(/\\./g, "")) || (text.replace(/\\./g, "").match(/[*+{]/g) ?? []).length > 2) return undefined;
  try {
    return new RegExp(text, "g");
  } catch {
    return undefined;
  }
}

/** `>=1.19-0`, `^1.2 || 2.x`, compared as Helm does it. */
export function fitsVersion(wanted: string, have: string): Value {
  // The parts that are given: `1.2` and `1.2.x` stand for every `1.2` there is.
  const parts = (v: string): number[] => {
    const all = (/^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?/.exec(v) ?? []).slice(1);
    const open = all.findIndex((x) => x === undefined || !/^\d/.test(x));
    return (open < 0 ? all : all.slice(0, open)).map(Number);
  };
  const mine = parts(have.trim());
  // Versions before a release have rules of their own.
  if (mine.length === 0 || unsure(wanted) || /^v?[\d.]+-/.test(have.trim()) || /\s-\s/.test(wanted)) return UNKNOWN;
  while (mine.length < 3) mine.push(0);
  const order = (other: number[]): number => other.reduce((d, n, i) => d || mine[i] - n, 0);
  let known = true;
  const ok = wanted.split("||").some((all) =>
    (all.replace(/([<>=!^~])\s+/g, "$1").match(/[^\s,]+/g) ?? []).every((one) => {
      const m = /^(>=|<=|>|<|=|!=|\^|~|)(v?\d.*|[xX*])$/.exec(one);
      if (!m) return (known = false);
      const other = parts(m[2]);
      const near = order(other);
      const exact = order([...other, 0, 0, 0].slice(0, 3));
      // `^` holds the first part that is not zero, `~` the second.
      const first = other.findIndex((n) => n !== 0);
      const held = m[1] === "^" ? (first < 0 ? other.length : first + 1) : 2;
      return m[1] === ">=" ? exact >= 0 : m[1] === "<=" ? near <= 0 : m[1] === ">" ? near > 0 : m[1] === "<" ? exact < 0 : m[1] === "!=" ? near !== 0 : m[1] === "^" || m[1] === "~" ? exact >= 0 && order(other.slice(0, held)) === 0 : near === 0;
    })
  );
  return known ? ok : UNKNOWN;
}

export class Templates {
  readonly defined = new Map<string, Part[]>();
  private steps = 0;
  private chars = 0;
  private depth = 0;
  private gaps = 0;

  /** Splits a file into its parts, and keeps what it defines. */
  read(source: string): Part[] {
    return readTemplate(source, this.defined, () => this.step());
  }

  /** One file with the data it is given. */
  render(parts: Part[], data: Value): Rendered {
    const out = new Output();
    this.depth = 0;
    this.run(parts, data, this.root(data), out);
    return { text: out.text, pieces: out.pieces, gaps: out.gaps };
  }

  private root(data: Value): Scope {
    const scope = new Scope();
    scope.declare("$", data);
    return scope;
  }

  private step(n = 1): void {
    if ((this.steps += n) > MAX_STEPS) throw new TooMuch();
  }

  private made(length: number): void {
    if ((this.chars += length) > MAX_CHARS) throw new TooMuch();
  }

  private run(parts: Part[], dot: Value, scope: Scope, out: Output): "break" | "continue" | undefined {
    for (const p of parts) {
      this.step();
      if (p.is === "text") {
        this.made(p.text.length);
        out.write(p.text, p.at, true);
      } else if (p.is === "print") {
        const v = this.pipeline(p.pipeline, dot, scope, out, p.at);
        if (p.pipeline.names.length > 0) continue;
        const text = show(v);
        this.made(text.length);
        out.write(text, p.at, false);
      } else if (p.is === "template") {
        const text = this.include(p.name, p.pipeline && this.pipeline(p.pipeline, dot, scope, out, p.at), out);
        out.write(text, p.at, false);
      } else if (p.is === "jump") return p.to;
      else {
        const inner = new Scope(scope);
        const v = this.pipeline(p.pipeline, dot, inner, out, p.at, p.is === "range");
        const yes = p.is === "range" && typeof v === "number" ? v > 0 : truth(v);
        if (yes === undefined) {
          out.gaps.push(out.text.length);
          this.gaps++;
          continue;
        }
        const jump = !yes ? this.run(p.otherwise, dot, inner, out) : p.is === "range" ? this.range(p.pipeline.names, v, p.body, inner, out) : this.run(p.body, p.is === "with" ? v : dot, inner, out);
        if (jump) return jump;
      }
    }
    return undefined;
  }

  private range(names: string[], v: Value, body: Part[], scope: Scope, out: Output): undefined {
    const entries: [Value, Value][] = isDict(v)
      ? [...v].sort(([a], [b]) => (a < b ? -1 : 1))
      : Array.isArray(v)
        ? v.map((x, i) => [i, x])
        : typeof v === "number"
          ? Array.from({ length: Math.min(v, 1000) }, (_, i) => [i, i])
          : [];
    for (const [key, value] of entries) {
      this.step();
      const inner = new Scope(scope);
      if (names.length === 1) inner.declare(names[0], value);
      else if (names.length > 1) {
        inner.declare(names[0], key);
        inner.declare(names[1], value);
      }
      if (this.run(body, value, inner, out) === "break") break;
    }
    return undefined;
  }

  private include(name: string, data: Value, out: Output | undefined): string {
    const body = this.defined.get(name);
    if (!body || unsure(name)) return UNKNOWN;
    if (this.depth >= MAX_DEPTH) throw new TooMuch();
    this.depth++;
    const inner = new Output();
    this.run(body, data, this.root(data), inner);
    this.depth--;
    if (inner.gaps.length > 0) out?.gaps.push(out.text.length);
    return inner.text;
  }

  private pipeline(p: Pipeline, dot: Value, scope: Scope, out: Output, at: number, forRange = false): Value {
    let last: Value;
    p.commands.forEach((command, i) => {
      this.step();
      const [first, ...rest] = command;
      const args = rest.map((x) => this.operand(x, dot, scope, out, at));
      if (i > 0) args.push(last);
      if (first.is === "function") last = this.call(first.name, args, out);
      else {
        const v = this.operand(first, dot, scope, out, at);
        last = typeof v === "function" ? v(...args) : v;
      }
    });
    if (!forRange && p.names.length > 0) {
      const name = p.names[p.names.length - 1];
      if (p.declares) scope.declare(name, last);
      else scope.assign(name, last);
    }
    return last;
  }

  private operand(o: Operand, dot: Value, scope: Scope, out: Output, at: number): Value {
    if (o.is === "value") return o.value;
    if (o.is === "function") return this.call(o.name, [], out);
    return field(o.is === "dot" ? dot : o.is === "variable" ? scope.get(o.name) : this.pipeline(o.pipeline, dot, scope, out, at), o.path);
  }

  private call(name: string, args: Value[], out: Output): Value {
    if (name === "include") return this.include(show(args[0]), args[1], out);
    if (name === "tpl") {
      const text = show(args[0]);
      if (unsure(text) && !text.includes("{{")) return text;
      if (this.depth >= MAX_DEPTH) throw new TooMuch();
      this.depth++;
      this.step(1 + Math.floor(text.length / 100));
      const inner = new Output();
      this.run(this.read(text), args[1], this.root(args[1]), inner);
      this.depth--;
      return inner.text;
    }
    // It does not install like this, so something is set that is not here.
    if (name === "fail") {
      out.gaps.push(out.text.length);
      return "";
    }
    const known = name.replace(/^must(?=[A-Z])/, "").replace(/^[A-Z]/, (c) => c.toLowerCase());
    const f = Object.hasOwn(FUNCTIONS, known) ? FUNCTIONS[known] : undefined;
    if (!f) return UNKNOWN;
    const size = this.size(args);
    this.step(1 + Math.floor(size / 50));
    const v = f(args, this);
    if (typeof v === "string") this.made(v.length);
    return v;
  }

  /** How much a function gets to work on. A small template can build something that is huge when it is written out. */
  size(v: Value): number {
    let n = 0;
    const visit = (x: Value, depth: number): void => {
      if (++n > MAX_STEPS || depth > 200) throw new TooMuch();
      if (typeof x === "string") n += x.length / 1000;
      else if (Array.isArray(x)) for (const y of x) visit(y, depth + 1);
      else if (isDict(x)) for (const y of x.values()) visit(y, depth + 1);
    };
    visit(v, 0);
    return n;
  }

  /** Throws before a text is made that is far too long. */
  room(length: number): void {
    if (this.chars + length > MAX_CHARS) throw new TooMuch();
  }
}

function plain(v: Value): unknown {
  if (Array.isArray(v)) return v.map(plain);
  if (isDict(v)) return new Map([...v].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => [k, plain(x)]));
  return typeof v === "function" ? UNKNOWN : v ?? null;
}

function toJson(v: Value): string {
  if (Array.isArray(v)) return `[${v.map(toJson).join(",")}]`;
  if (isDict(v)) return `{${[...v].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => `${JSON.stringify(k)}:${toJson(x)}`).join(",")}}`;
  return typeof v === "function" ? JSON.stringify(UNKNOWN) : JSON.stringify(v ?? null);
}

function readData(text: Value): Value {
  if (unsure(text)) return UNKNOWN;
  try {
    return fromPlain(parse(show(text), { maxAliasCount: 100, logLevel: "silent" }));
  } catch {
    return UNKNOWN;
  }
}

function copy(v: Value): Value {
  return Array.isArray(v) ? v.map(copy) : isDict(v) ? new Map([...v].map(([k, x]) => [k, copy(x)])) : v;
}

function indent(text: string, by: number, t: Templates): string {
  const pad = " ".repeat(Math.min(Math.max(by, 0), 200));
  const lines = text.split("\n");
  t.room(text.length + lines.length * pad.length);
  return lines.map((l) => pad + l).join("\n");
}

function dig(args: Value[]): Value {
  let v = args[args.length - 1];
  for (const key of args.slice(0, -2)) {
    if (v === UNKNOWN || unsure(key)) return UNKNOWN;
    if (!isDict(v) || !v.has(show(key))) return args[args.length - 2];
    v = v.get(show(key));
  }
  return v;
}

const list = (v: Value): Value[] => (Array.isArray(v) ? v : []);
/** For a function on a list or dictionary: not known when that is not. */
const over = (f: (args: Value[], t: Templates) => Value, at = 0): ((args: Value[], t: Templates) => Value) => (args, t) => (args[at < 0 ? args.length + at : at] === UNKNOWN ? UNKNOWN : f(args, t));
const onText = (f: (text: string) => string): ((args: Value[], t: Templates) => Value) => (args) => f(show(args[args.length - 1]));

const FUNCTIONS: Record<string, (args: Value[], t: Templates) => Value> = {
  and: (a) => {
    let sure = true;
    for (const x of a) {
      const v = truth(x);
      if (v === false) return x;
      if (v === undefined) sure = false;
    }
    return sure ? a[a.length - 1] : UNKNOWN;
  },
  or: (a) => {
    let sure = true;
    for (const x of a) {
      const v = truth(x);
      if (v === true) return x;
      if (v === undefined) sure = false;
    }
    return sure ? a[a.length - 1] : UNKNOWN;
  },
  not: ([a]) => (truth(a) === undefined ? UNKNOWN : !truth(a)),
  eq: ([a, ...b]) => {
    const r = b.map((x) => same(a, x));
    return r.includes(true) ? true : r.includes(UNKNOWN) ? UNKNOWN : false;
  },
  ne: ([a, b]) => {
    const r = same(a, b);
    return r === UNKNOWN ? UNKNOWN : !r;
  },
  lt: ([a, b]) => by((n) => n < 0)(a, b),
  le: ([a, b]) => by((n) => n <= 0)(a, b),
  gt: ([a, b]) => by((n) => n > 0)(a, b),
  ge: ([a, b]) => by((n) => n >= 0)(a, b),
  default: ([d, v]) => (truth(v) === undefined ? UNKNOWN : truth(v) ? v : d),
  empty: ([a]) => (truth(a) === undefined ? UNKNOWN : !truth(a)),
  any: (a) => {
    const v = a.map(truth);
    return v.includes(true) ? true : v.includes(undefined) ? UNKNOWN : false;
  },
  all: (a) => {
    const v = a.map(truth);
    return v.includes(false) ? false : v.includes(undefined) ? UNKNOWN : true;
  },
  coalesce: (a) => a.find((x) => truth(x) !== false),
  ternary: ([a, b, c]) => (truth(c) === undefined ? UNKNOWN : truth(c) ? a : b),
  // Whoever installs the chart has to set it.
  required: ([, v]) => (v === undefined || v === null || v === "" ? UNKNOWN : v),
  lookup: () => new Map(),
  print: (a) => a.map(show).join(""),
  println: (a) => `${a.map(show).join(" ")}\n`,
  printf: ([f, ...a]) => {
    let i = 0;
    return show(f).replace(/%[-+# 0]*\d{0,3}(?:\.\d{1,3})?([a-zA-Z%])/g, (_, verb: string) => {
      if (verb === "%") return "%";
      const v = a[i++];
      return verb === "q" ? JSON.stringify(show(v)) : verb === "d" && typeof v === "number" ? String(Math.trunc(v)) : verb === "t" ? String(v) : show(v);
    });
  },
  quote: (a) => a.filter((x) => x !== undefined && x !== null).map((x) => JSON.stringify(show(x))).join(" "),
  squote: (a) => a.filter((x) => x !== undefined && x !== null).map((x) => `'${show(x)}'`).join(" "),
  toString: (a: Value[]) => show(a[0]),
  toStrings: over(([a]) => list(a).map(show)),
  toYaml: ([a]) => (a === UNKNOWN ? UNKNOWN : typeof a === "string" && a.includes("\n") ? JSON.stringify(a) : stringify(plain(a), { lineWidth: 0, aliasDuplicateObjects: false, indentSeq: false }).trimEnd()),
  toPrettyJson: ([a]) => (a === UNKNOWN ? UNKNOWN : toJson(a)),
  toRawJson: ([a]) => (a === UNKNOWN ? UNKNOWN : toJson(a)),
  toJson: ([a]) => (a === UNKNOWN ? UNKNOWN : toJson(a)),
  fromYaml: ([a]) => readData(a),
  fromJson: ([a]) => readData(a),
  fromYamlArray: ([a]) => readData(a),
  fromJsonArray: ([a]) => readData(a),
  indent: ([n, s], t) => indent(show(s), integer(n), t),
  nindent: ([n, s], t) => `\n${indent(show(s), integer(n), t)}`,
  trim: onText((s) => s.trim()),
  trimAll: ([c, s]) => trimOf(show(s), show(c), true, true),
  trimPrefix: ([p, s]) => (p !== "" && show(s).startsWith(show(p)) ? show(s).slice(show(p).length) : show(s)),
  trimSuffix: ([p, s]) => (p !== "" && show(s).endsWith(show(p)) ? show(s).slice(0, -show(p).length) : show(s)),
  trunc: ([n, s]) => (integer(n) >= 0 ? show(s).slice(0, integer(n)) : show(s).slice(integer(n))),
  substr: ([a, b, s]) => (unsure(s) ? UNKNOWN : integer(b) < 0 ? show(s).slice(Math.max(0, integer(a))) : show(s).slice(Math.max(0, integer(a)), integer(b))),
  base: onText((s) => path.posix.basename(s) || "."),
  dir: onText((s) => path.posix.dirname(s)),
  lower: onText((s) => s.toLowerCase()),
  upper: onText((s) => s.toUpperCase()),
  title: onText((s) => s.replace(/(^|\s)\S/g, (c) => c.toUpperCase())),
  untitle: onText((s) => s.replace(/(^|\s)\S/g, (c) => c.toLowerCase())),
  nospace: onText((s) => s.replace(/\s/g, "")),
  kebabcase: onText((s) => s.replace(/([a-z\d])([A-Z])/g, "$1-$2").replace(/[\s_]/g, "-").toLowerCase()),
  snakecase: onText((s) => s.replace(/([a-z\d])([A-Z])/g, "$1_$2").replace(/[\s-]/g, "_").toLowerCase()),
  replace: ([from, to, s], t) => {
    const parts = show(s).split(show(from));
    if (from === "") return UNKNOWN;
    t.room(show(s).length + parts.length * show(to).length);
    return parts.join(show(to));
  },
  repeat: ([n, s], t) => {
    const times = Math.max(0, integer(n));
    t.room(times * show(s).length);
    return show(s).repeat(times);
  },
  cat: (a) => a.map(show).join(" "),
  contains: ([a, b]) => about((p, s) => s.includes(p))(a, b),
  hasPrefix: ([a, b]) => about((p, s) => s.startsWith(p))(a, b),
  hasSuffix: ([a, b]) => about((p, s) => s.endsWith(p))(a, b),
  regexMatch: ([re, s]) => {
    const p = pattern(re);
    return !p || unsure(s) || show(s).length > 500 ? UNKNOWN : p.test(show(s));
  },
  regexReplaceAll: ([re, s, to]) => {
    const p = pattern(re);
    return !p || show(s).length > 500 || show(to).length > 100 || /\$/.test(show(to)) ? UNKNOWN : show(s).replace(p, show(to));
  },
  regexReplaceAllLiteral: (a, t) => FUNCTIONS.regexReplaceAll(a, t),
  semverCompare: ([a, b]) => fitsVersion(show(a), show(b)),
  b64enc: ([s]) => (unsure(s) ? UNKNOWN : Buffer.from(show(s)).toString("base64")),
  b64dec: ([s]) => (unsure(s) ? UNKNOWN : Buffer.from(show(s), "base64").toString()),
  int: ([a]) => (unsure(a) ? UNKNOWN : integer(a)),
  int64: ([a]) => (unsure(a) ? UNKNOWN : integer(a)),
  float64: ([a]) => (unsure(a) ? UNKNOWN : number(a)),
  atoi: ([a]) => (unsure(a) ? UNKNOWN : integer(a)),
  add: (a) => math((x, y) => x + y)(...a),
  add1: ([a]) => math((x, y) => x + y)(a, 1),
  sub: (a) => math((x, y) => x - y)(...a),
  mul: (a) => math((x, y) => x * y)(...a),
  div: (a) => math((x, y) => Math.trunc(x / y))(...a),
  mod: (a) => math((x, y) => x % y)(...a),
  addf: (a) => math((x, y) => x + y)(...a),
  subf: (a) => math((x, y) => x - y)(...a),
  mulf: (a) => math((x, y) => x * y)(...a),
  divf: (a) => math((x, y) => x / y)(...a),
  max: (a) => math((x, y) => Math.max(x, y))(...a),
  min: (a) => math((x, y) => Math.min(x, y))(...a),
  ceil: ([a]) => (unsure(a) ? UNKNOWN : Math.ceil(number(a))),
  floor: ([a]) => (unsure(a) ? UNKNOWN : Math.floor(number(a))),
  round: ([a]) => (unsure(a) ? UNKNOWN : Math.round(number(a))),
  kindIs: ([k, v]) => isKind(k, v),
  typeIs: ([k, v]) => isKind(k, v),
  kindOf: ([v]) => (v === UNKNOWN ? UNKNOWN : kind(v)),
  typeOf: ([v]) => (v === UNKNOWN ? UNKNOWN : kind(v)),
  list: (a) => a,
  tuple: (a) => a,
  dict: (a) => new Map(a.flatMap((k, i) => (i % 2 === 0 ? [[show(k), a[i + 1]] as [string, Value]] : []))),
  get: over(([d, k]) => (unsure(k) ? UNKNOWN : isDict(d) ? (d.get(show(k)) ?? "") : "")),
  set: over(([d, k, v]) => {
    if (isDict(d)) d.set(show(k), v);
    return d;
  }),
  unset: over(([d, k]) => {
    if (isDict(d)) d.delete(show(k));
    return d;
  }),
  hasKey: over(([d, k]) => (unsure(k) ? UNKNOWN : isDict(d) && d.has(show(k)))),
  keys: over((a) => a.flatMap((d) => (isDict(d) ? [...d.keys()] : []))),
  values: over(([d]) => (isDict(d) ? [...d.values()] : [])),
  pick: over(([d, ...k]) => new Map(isDict(d) ? [...d].filter(([x]) => k.includes(x)) : [])),
  omit: over(([d, ...k]) => new Map(isDict(d) ? [...d].filter(([x]) => !k.includes(x)) : [])),
  pluck: ([k, ...a]) => a.flatMap((d) => (isDict(d) && d.has(show(k)) ? [d.get(show(k))] : [])),
  dig,
  // The first dictionary wins, and is changed.
  merge: over((a) => mergeInto(a[0], [...a.slice(1)].reverse().reduce((x, y) => overlay(x, y), new Map() as Value), true)),
  mergeOverwrite: over((a) => mergeInto(a[0], a.slice(1).reduce((x, y) => overlay(x, y), new Map() as Value), false)),
  deepCopy: ([a]) => copy(a),
  index: (a) => a.slice(1).reduce<Value>((v, k) => (v === UNKNOWN || unsure(k) ? UNKNOWN : isDict(v) ? v.get(show(k)) : Array.isArray(v) ? v[integer(k)] : undefined), a[0]),
  len: over(([a]) => (isDict(a) ? a.size : Array.isArray(a) || typeof a === "string" ? a.length : 0)),
  first: over(([a]) => list(a)[0]),
  last: over(([a]) => list(a).at(-1)),
  rest: over(([a]) => list(a).slice(1)),
  initial: over(([a]) => list(a).slice(0, -1)),
  append: over(([a, x]) => [...list(a), x]),
  prepend: over(([a, x]) => [x, ...list(a)]),
  concat: (a) => {
    const out: Value[] = [];
    append(out, ...a.map(list));
    return a.includes(UNKNOWN) ? UNKNOWN : out;
  },
  compact: over(([a]) => list(a).filter((x) => truth(x) !== false)),
  uniq: over(([a]) => [...new Set(list(a))]),
  without: over(([a, ...x]) => list(a).filter((y) => !x.includes(y))),
  has: over(([x, a]) => (unsure(x) ? UNKNOWN : list(a).includes(x)), 1),
  reverse: over(([a]) => [...list(a)].reverse()),
  sortAlpha: over(([a]) => list(a).map(show).sort()),
  join: over(([by, a], t) => {
    const parts = Array.isArray(a) ? a.map(show) : [show(a)];
    t.room(parts.length * show(by).length);
    return parts.join(show(by));
  }, 1),
  splitList: ([by, s]) => (unsure(s) || by === "" ? UNKNOWN : show(s).split(show(by))),
  split: ([by, s]) => (unsure(s) || by === "" ? UNKNOWN : new Map(show(s).split(show(by)).map((x, i) => [`_${i}`, x]))),
  until: ([n]) => (unsure(n) ? UNKNOWN : Array.from({ length: Math.min(Math.max(0, integer(n)), 1000) }, (_, i) => i))
};

function mergeInto(target: Value, more: Value, keep: boolean): Value {
  if (!isDict(target) || !isDict(more)) return target;
  const all = keep ? overlay(more, target) : overlay(target, more);
  if (isDict(all)) for (const [k, v] of all) target.set(k, v);
  return target;
}

function trimOf(s: string, chars: string, start: boolean, end: boolean): string {
  let a = 0;
  let b = s.length;
  if (start) while (a < b && chars.includes(s[a])) a++;
  if (end) while (b > a && chars.includes(s[b - 1])) b--;
  return s.slice(a, b);
}
