import { makeDoc, type Origin, type ParsedDoc, type TNode, type TProp } from "./tree.js";
import { MAX_DEPTH } from "./yaml.js";

type Obj = Extract<TNode, { kind: "object" }>;

/** Finding a table by name among thousands. */
const index = new WeakMap<Obj, Map<string, TProp>>();

function names(node: Obj): Map<string, TProp> {
  const known = index.get(node) ?? new Map<string, TProp>();
  index.set(node, known);
  return known;
}

/** Reads the parts of TOML that client configuration uses, keeping positions. */
export function parseToml(file: string, text: string, origin?: Origin): ParsedDoc {
  const doc = makeDoc(file, text, origin);
  const root: Obj = { kind: "object", props: [], offset: 0, path: "" };
  let error: string | undefined;
  try {
    new Reader(text, root).run();
  } catch (e) {
    error = `not valid TOML: ${e instanceof RangeError ? "nested too deeply" : (e as Error).message}`;
  }
  return { doc, roots: [root], error };
}

function joinPath(parent: string, key: string): string {
  const safe = /^[\w$@/-]+$/.test(key) ? key : JSON.stringify(key);
  return parent === "" ? safe : `${parent}.${safe}`;
}

const ESCAPES: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\u001b", '"': '"', "\\": "\\" };

class Reader {
  private i = 0;
  private depth = 0;
  constructor(
    private readonly text: string,
    private readonly root: Obj
  ) {}

  run(): void {
    if (this.text.charCodeAt(0) === 0xfeff) this.i = 1;
    let table = this.root;
    for (;;) {
      this.space(true);
      if (this.i >= this.text.length) return;
      if (this.text[this.i] === "[") {
        const many = this.text[this.i + 1] === "[";
        const at = this.i;
        this.i += many ? 2 : 1;
        const keys = this.keys();
        this.expect(many ? "]]" : "]");
        table = this.open(this.root, keys, at, many);
      } else {
        this.pair(table);
      }
      this.space(false);
      if (this.i < this.text.length && !/[\r\n]/.test(this.text[this.i])) this.fail("text after a value");
    }
  }

  private fail(what: string): never {
    throw new Error(`${what} at line ${this.text.slice(0, this.i).split("\n").length}`);
  }

  private expect(s: string): void {
    this.space(false);
    if (!this.text.startsWith(s, this.i)) this.fail(`expected ${s}`);
    this.i += s.length;
  }

  private space(lines: boolean): void {
    for (; this.i < this.text.length; this.i++) {
      const c = this.text[this.i];
      if (c === "#") {
        while (this.i < this.text.length && this.text[this.i] !== "\n") this.i++;
        this.i--;
      } else if (!(c === " " || c === "\t" || (lines && (c === "\n" || c === "\r")))) return;
    }
  }

  private keys(): { key: string; at: number }[] {
    const out: { key: string; at: number }[] = [];
    for (;;) {
      this.space(false);
      const at = this.i;
      const c = this.text[this.i];
      if (c === '"' || c === "'") out.push({ key: this.string(), at });
      else {
        const m = /^[A-Za-z\d_-]+/.exec(this.text.slice(this.i, this.i + 256));
        if (!m) this.fail("expected a key");
        this.i += m[0].length;
        out.push({ key: m[0], at });
      }
      this.space(false);
      if (this.text[this.i] !== ".") return out;
      this.i++;
    }
  }

  private open(from: Obj, keys: { key: string; at: number }[], at: number, many: boolean): Obj {
    let node = from;
    keys.forEach(({ key, at: keyAt }, n) => {
      const last = n === keys.length - 1;
      const path = joinPath(node.path, key);
      const known = names(node);
      let prop: TProp | undefined = known.get(key);
      if (!prop) {
        prop = { key, offset: keyAt, value: last && many ? { kind: "array", items: [], offset: at, path } : { kind: "object", props: [], offset: at, path } };
        node.props.push(prop);
        known.set(key, prop);
      }
      let next = prop.value;
      if (next.kind === "array") {
        if (last && many) next.items.push({ kind: "object", props: [], offset: at, path: `${path}[${next.items.length}]` });
        next = next.items[next.items.length - 1];
      }
      if (next?.kind !== "object") this.fail(`${key} is defined twice`);
      node = next;
    });
    return node;
  }

  private pair(table: Obj): void {
    const keys = this.keys();
    this.expect("=");
    this.space(false);
    const holder = keys.length > 1 ? this.open(table, keys.slice(0, -1), keys[0].at, false) : table;
    const { key, at } = keys[keys.length - 1];
    const prop = { key, offset: at, value: this.value(joinPath(holder.path, key)) };
    holder.props.push(prop);
    names(holder).set(key, prop);
  }

  private value(path: string): TNode {
    const offset = this.i;
    const c = this.text[this.i];
    if (c === '"' || c === "'") return { kind: "scalar", value: this.string(), offset, path };
    if ((c === "[" || c === "{") && ++this.depth > MAX_DEPTH) throw new RangeError("depth");
    if (c === "[") {
      this.i++;
      const items: TNode[] = [];
      for (;;) {
        this.space(true);
        if (this.text[this.i] === "]") break;
        items.push(this.value(`${path}[${items.length}]`));
        this.space(true);
        if (this.text[this.i] === ",") this.i++;
        else if (this.text[this.i] !== "]") this.fail("expected , or ]");
      }
      this.i++;
      this.depth--;
      return { kind: "array", items, offset, path };
    }
    if (c === "{") {
      this.i++;
      const node: Obj = { kind: "object", props: [], offset, path };
      for (;;) {
        this.space(true);
        if (this.text[this.i] === "}") break;
        this.pair(node);
        this.space(true);
        if (this.text[this.i] === ",") this.i++;
        else if (this.text[this.i] !== "}") this.fail("expected , or }");
      }
      this.i++;
      this.depth--;
      return node;
    }
    const m = /^[^\s,\]}#]+(?: \d{2}:[^\s,\]}#]+)?/.exec(this.text.slice(this.i, this.i + 256));
    if (!m) this.fail("expected a value");
    this.i += m[0].length;
    const word = m[0];
    if (word === "true" || word === "false") return { kind: "scalar", value: word === "true", offset, path };
    if (!/^[+-]?(?:\d|inf|nan)/.test(word)) this.fail(`cannot read ${word.slice(0, 20)}`);
    return { kind: "scalar", value: word, offset, path };
  }

  private string(): string {
    const q = this.text[this.i];
    const long = this.text.startsWith(q.repeat(3), this.i);
    this.i += long ? 3 : 1;
    if (long) this.i += /^\r?\n/.exec(this.text.slice(this.i, this.i + 2))?.[0].length ?? 0;
    let out = "";
    for (; ; this.i++) {
      if (this.i >= this.text.length) this.fail("string without an end");
      const c = this.text[this.i];
      if (long ? this.text.startsWith(q.repeat(3), this.i) : c === q) {
        this.i += long ? 3 : 1;
        // A multi-line string may end in quotes of its own.
        while (long && this.text[this.i] === q) {
          out += q;
          this.i++;
        }
        return out;
      }
      if (!long && c === "\n") this.fail("string without an end");
      if (c !== "\\" || q === "'") {
        out += c;
        continue;
      }
      const next = this.text[++this.i];
      const hex = next === "u" ? 4 : next === "U" ? 8 : next === "x" ? 2 : 0;
      if (hex > 0) {
        const code = parseInt(this.text.slice(this.i + 1, this.i + 1 + hex), 16);
        if (!(code <= 0x10ffff)) this.fail("bad escape");
        out += String.fromCodePoint(code);
        this.i += hex;
      } else if (long && /\s/.test(next ?? "")) {
        while (/\s/.test(this.text[this.i + 1] ?? "")) this.i++;
      } else if (ESCAPES[next] !== undefined) out += ESCAPES[next];
      else this.fail("bad escape");
    }
  }
}
