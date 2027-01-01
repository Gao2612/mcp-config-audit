import { isSecretName } from "./secrets.js";
import type { TNode } from "./tree.js";

/** The values that Compose fills in, from the .env of the project. `undefined` when it is not set there. */
export type Lookup = (name: string) => string | undefined;

/** Where a name without a value stands for the variable of that name. */
const TAKES_NAMES = /(?:^|\.)(?:environment|build\.args)$/;
const MAX_DEPTH = 20;
const MAX_VALUE = 200;
/** How much longer all values of a file may become. */
const MAX_ADDED = 1_000_000;

const PLAIN_WORD = /^(?:true|false|yes|no|on|off|none|enabled?|disabled?|stdio|sse|https?|streamable|streamable[-_]https?|websocket|ws|host|bridge|unconfined|ALL|(?:CAP_)?SYS_ADMIN|\*)$/i;
const ADDRESS = /^(?:(?:\d{1,3}(?:\.\d{1,3}){3}|localhost|\[?::1?\]?)(?::\d{1,5}){0,2}|\d{1,5}(?:-\d{1,5})?)$/i;
const PATH = /^(?:(?:~|\.{1,2}|[A-Za-z]:)?[\\/][\w .\\/-]*|~|\.{1,2})$/;

/**
 * Whether a value may stand in the report. A password can be any text and be used anywhere, so only
 * what cannot be one is filled in. For the rest it is enough that it is set.
 */
function isOpen(name: string, value: string): boolean {
  if (PLAIN_WORD.test(value)) return true;
  return value.length <= MAX_VALUE && !isSecretName(name) && !/pass|pwd|secret|token|credential|pin(?:_|$)|_key(?:_|$)|dsn/i.test(name) && (ADDRESS.test(value) || PATH.test(value));
}

class Unreadable extends Error {}

/** Fills in the variables of one Compose file, as far as they are known, and remembers where. */
export class Interpolation {
  /** Names by the path of the value they are used in. */
  readonly used = new Map<string, Set<string>>();
  /**
   * The names that are written in a value and that the .env knows, also where nothing is filled in.
   * What the .env itself fills those in from is in `leads`, once for each name: a few lines can lead to thousands.
   */
  readonly asked = new Map<string, string[]>();
  readonly leads = new Map<string, string[]>();
  private asking = new Set<string>();
  private added = 0;
  private readonly known = new Map<string, string | undefined>();
  constructor(private readonly env: Lookup) {}

  tree(node: TNode): TNode {
    if (node.kind === "array") {
      // `- NAME` takes the value from outside.
      const bare = TAKES_NAMES.test(node.path);
      return { ...node, items: node.items.map((n) => (bare && n.kind === "scalar" && typeof n.value === "string" && /^[A-Za-z_]\w*$/.test(n.value) ? this.passed(n, n.value, `${n.value}=`) : this.tree(n))) };
    }
    if (node.kind === "object") {
      const bare = TAKES_NAMES.test(node.path);
      return { ...node, props: node.props.map((p) => ({ ...p, value: bare && p.value.kind === "scalar" && p.value.value === null ? this.passed(p.value, p.key, "") : this.tree(p.value) })) };
    }
    if (typeof node.value !== "string" || !node.value.includes("$")) return node;
    const names = new Set<string>();
    const text = this.ask(node.path, () => this.text(node.value as string, names));
    if (names.size === 0) return node;
    this.used.set(node.path, names);
    return { ...node, value: text === "true" ? true : text === "false" ? false : text };
  }

  private passed(node: TNode & { kind: "scalar" }, name: string, before: string): TNode {
    const raw = this.ask(node.path, () => this.value(name));
    if (raw === undefined) return node;
    this.used.set(node.path, new Set([name]));
    return { ...node, value: before + (raw === "" || isOpen(name, raw) ? raw : `\${${name}}`) };
  }

  private ask<T>(path: string, read: () => T): T {
    this.asking = new Set();
    const out = read();
    if (this.asking.size === 0) return out;
    // A key that is written twice, or another document of the file, has the same path.
    const same = this.asked.get(path);
    if (same) for (const n of this.asking) same.push(n);
    else this.asked.set(path, [...this.asking]);
    return out;
  }

  /** What the .env says, with the variables in it filled in. */
  private value(name: string, depth = 0): string | undefined {
    if (this.known.has(name)) {
      if (this.known.get(name) !== undefined) this.asking.add(name);
      return this.known.get(name);
    }
    let raw = this.env(name);
    if (raw !== undefined) this.asking.add(name);
    if (raw?.includes("$") && depth < MAX_DEPTH && raw.length <= MAX_VALUE) {
      // One that leads back to itself stays as it is.
      this.known.set(name, raw);
      const before = this.asking;
      this.asking = new Set();
      raw = this.text(raw, new Set(), depth + 1);
      if (this.asking.size > 0) this.leads.set(name, [...this.asking]);
      this.asking = before;
    }
    this.known.set(name, raw);
    return raw;
  }

  /** The text with its known variables filled in. `names` gets the ones that were. */
  private text(source: string, names: Set<string>, depth = 0): string {
    const own = new Set<string>();
    try {
      const { out } = this.read(source, 0, false, own, depth);
      if ((this.added += Math.max(0, out.length - source.length)) > MAX_ADDED) return source;
      for (const n of own) names.add(n);
      return out;
    } catch (e) {
      // Compose does not start with something like this either.
      if (e instanceof Unreadable) return source;
      throw e;
    }
  }

  /** Every character is looked at once: a `${` that is never closed ends the whole attempt. */
  private read(s: string, from: number, inside: boolean, names: Set<string>, depth: number): { out: string; end: number } {
    if (depth > MAX_DEPTH) throw new Unreadable();
    const out: string[] = [];
    let length = 0;
    let kept = from;
    const put = (text: string, upTo: number, next: number): void => {
      const before = s.slice(kept, upTo);
      out.push(before, text);
      kept = next;
      if ((length += before.length + text.length) > s.length + MAX_ADDED) throw new Unreadable();
    };
    let i = from;
    while (i < s.length) {
      if (inside && s[i] === "}") return { out: out.join("") + s.slice(kept, i), end: i };
      if (s[i] !== "$") {
        i++;
        continue;
      }
      if (s[i + 1] === "$") {
        i += 2;
        continue;
      }
      const braces = s[i + 1] === "{";
      let j = i + (braces ? 2 : 1);
      const start = j;
      if (/[A-Za-z_]/.test(s[j] ?? "")) while (/\w/.test(s[j] ?? "")) j++;
      const name = s.slice(start, j);
      if (name === "") {
        // `${env:HOME}` and the like belong to someone else.
        if (braces) throw new Unreadable();
        i++;
        continue;
      }
      if (!braces) {
        const raw = this.value(name, depth);
        if (raw !== undefined && (raw === "" || isOpen(name, raw))) {
          names.add(name);
          put(raw, i, j);
        }
        i = j;
        continue;
      }
      const op = /^:?[-?+]/.exec(s.slice(j, j + 2))?.[0] ?? "";
      const inner = new Set<string>();
      const word = this.read(s, j + op.length, true, inner, depth + 1);
      if (op === "" && word.end !== j) throw new Unreadable();
      const next = word.end + 1;
      const raw = this.value(name, depth);
      const filled = this.choose(name, op, raw, word.out);
      if (filled !== undefined) {
        if (raw !== undefined) names.add(name);
        // The word behind the variable only counts where it is used.
        if (filled === word.out && filled !== raw) for (const n of inner) names.add(n);
        put(filled, i, next);
      } else if (inner.size > 0) {
        for (const n of inner) names.add(n);
        put(`\${${name}${op}${word.out}}`, i, next);
      }
      i = next;
    }
    if (inside) throw new Unreadable();
    return { out: out.join("") + s.slice(kept), end: i };
  }

  /** `undefined` where the expression stays as it is, because its value is not known or not to be shown. */
  private choose(name: string, op: string, raw: string | undefined, word: string): string | undefined {
    if (raw === undefined) return undefined;
    const empty = raw === "" && op.startsWith(":");
    if (op.endsWith("+")) return empty ? "" : word;
    if (op.endsWith("-") && empty) return word;
    // `:?` stops Compose when it is empty, so whoever starts it has set it.
    if (op.endsWith("?") && raw === "") return empty ? undefined : "";
    if (raw === "" || isOpen(name, raw)) return raw;
    // It is set, so an empty default does not count. One with something in it is still worth a look.
    return op.endsWith("-") && word === "" ? `\${${name}}` : undefined;
  }
}
