import fs from "node:fs";
import path from "node:path";
import { makeSetting, replaced } from "./settings.js";
import { locAt, type TextDoc } from "./tree.js";
import type { Setting } from "./types.js";

const LINE = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.-]*)[ \t]*(?:=|:[ \t])[ \t]*/;
const MAX_QUOTED = 20_000;

/** `.env`, `.env.example`, `server.env`. An `.env.vault` holds nothing but encrypted text. */
export function isEnvFile(name: string): boolean {
  return /^\.env(?:\.[\w-]+)*$|^(?:[\w-]+\.)+env(?:\.(?:example|sample|template|dist|tmpl))?$|^env\.(?:example|sample|template|dist)$/i.test(name) && !/^\.env\.(?:vault|keys|enc|encrypted)$|\.d\.|\.(?:ts|js|json|md|hbs)$/i.test(name);
}

/** A file to copy and fill in, not one that a server runs with. */
export function isEnvTemplate(name: string): boolean {
  return /(?:^|[._-])(?:example|examples|sample|template|tmpl|dist|defaults?)(?:$|[._-])/i.test(name);
}

/** The variables of an env file, the last one of a name, the ones before it, and the ones it only shows, as in `# AUTH_REQUIRED=true`. */
export function readEnv(doc: TextDoc): { set: Setting[]; earlier: Setting[]; shown: Setting[] } {
  const all: Setting[] = [];
  const out = new Map<string, Setting>();
  const shown: Setting[] = [];
  const { text } = doc;
  for (let at = text.charCodeAt(0) === 0xfeff ? 1 : 0; at < text.length; ) {
    const end = lineEnd(text, at);
    const m = LINE.exec(text.slice(at, Math.min(end, at + 1000)));
    let next = end + 1;
    const comment = /^[ \t]*#+[ \t]*([A-Z][A-Z\d_]*)=(\S*)[ \t]*$/.exec(text.slice(at, Math.min(end, at + 1000)).trimEnd());
    if (comment) shown.push(makeSetting(comment[1], comment[2], "env", locAt(doc, at, comment[1])));
    if (m) {
      const start = at + m[0].length;
      const quote = text[start];
      let value: string | undefined;
      if (start < end && /["'`]/.test(quote)) {
        const close = closing(text, start + 1, quote);
        if (close !== undefined) {
          value = text.slice(start + 1, close);
          next = lineEnd(text, close) + 1;
        }
      }
      value ??= text.slice(start, end).replace(/(?:^|[ \t])#.*$/s, "").trim();
      out.delete(m[1]);
      const x = makeSetting(m[1], value, "env", locAt(doc, at + m[0].search(/\S/), m[1]));
      out.set(m[1], x);
      all.push(x);
    }
    at = next;
  }
  return { set: [...out.values()], earlier: replaced(all, out), shown };
}

function lineEnd(text: string, from: number): number {
  const i = text.indexOf("\n", from);
  return i < 0 ? text.length : i;
}

function closing(text: string, from: number, quote: string): number | undefined {
  const stop = Math.min(text.length, from + MAX_QUOTED);
  for (let i = from; i < stop; i++) {
    if (text[i] === "\\" && quote === '"') i++;
    else if (text[i] === quote) return i;
  }
  return undefined;
}

/**
 * Whether an env file stays on this machine: it is in a Git repository that is
 * told to ignore it and does not hold it already. A credential in such a file is
 * where it belongs. Without the repository this is a copy, and so is the file.
 */
export function staysLocal(file: string, cache = new Map<string, Buffer | undefined>()): boolean {
  const read = (name: string): Buffer | undefined => {
    if (!cache.has(name)) cache.set(name, readSmall(name));
    return cache.get(name);
  };
  const folders: string[] = [];
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    folders.push(dir);
    if (exists(path.join(dir, ".git")) || path.dirname(dir) === dir) break;
  }
  const root = folders[folders.length - 1];
  if (!isRepository(path.join(root, ".git"))) return false;
  const inside = (dir: string): string => path.relative(dir, file).split(path.sep).join("/");
  for (const dir of folders) {
    const verdict = ignoredBy(read(path.join(dir, ".gitignore"))?.toString("utf8") ?? "", inside(dir));
    // The nearest file that says anything decides.
    if (verdict === undefined) continue;
    const index = verdict ? read(path.join(root, ".git", "index")) : undefined;
    return verdict && !(index && tracks(index, inside(root)));
  }
  return false;
}

function ignoredBy(rules: string, rel: string): boolean | undefined {
  let verdict: boolean | undefined;
  const parts = rel.split("/");
  const paths = parts.map((_, i) => parts.slice(0, i + 1).join("/"));
  for (const raw of rules.split("\n").slice(0, 5000)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const not = line.startsWith("!");
    const rule = line.slice(not ? 1 : 0).replace(/^(?:\*\*\/)+/, "").replace(/\/\*{0,2}$/, "");
    // A rule with a slash in it is about one place, any other about a name. A folder that is ignored takes what is in it along.
    const names = rule.includes("/") ? paths : parts;
    if (names.some((n) => fits(rule.replace(/^\//, ""), n))) verdict = !not;
  }
  return verdict;
}

/** `*` and `?` as in a file name, in time that does not depend on how many there are. */
function fits(rule: string, name: string): boolean {
  let r = 0;
  let n = 0;
  let star = -1;
  let from = 0;
  while (n < name.length) {
    if (rule[r] === "*") {
      star = r++;
      from = n;
    } else if (r < rule.length && (rule[r] === name[n] || (rule[r] === "?" && name[n] !== "/"))) {
      r++;
      n++;
    } else if (star >= 0 && (name[from] !== "/" || rule[star + 1] === "*")) {
      r = star + 1;
      n = ++from;
    } else return false;
  }
  while (rule[r] === "*") r++;
  return r === rule.length;
}

/** A folder with a `HEAD` in it, or the file that stands for one in a worktree or submodule. */
function isRepository(git: string): boolean {
  return exists(path.join(git, "HEAD")) || (exists(git) && !fs.lstatSync(git).isDirectory());
}

function exists(file: string): boolean {
  try {
    return fs.lstatSync(file, { throwIfNoEntry: false }) !== undefined;
  } catch {
    return false;
  }
}

/** An entry of the index is its path after two bytes that end in the path's length. */
function tracks(index: Buffer, rel: string): boolean {
  const name = Buffer.from(rel, "utf8");
  for (let i = index.indexOf(name); i >= 0; i = index.indexOf(name, i + 1)) {
    if (i >= 2 && index[i + name.length] === 0 && (index.readUInt16BE(i - 2) & 0xfff) === name.length) return true;
  }
  return false;
}

function readSmall(file: string): Buffer | undefined {
  try {
    const st = fs.lstatSync(file);
    return st.isFile() && st.size <= 64 * 1024 * 1024 ? fs.readFileSync(file) : undefined;
  } catch {
    return undefined;
  }
}
