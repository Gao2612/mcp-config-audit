import { readContainerRun } from "./container.js";
import { parseJson, type TextDoc, type TNode, type TProp } from "./tree.js";

/** Commands in a guide that put a server into a client, or start one in a container. */
export const SERVER_COMMAND = /\bmcp\s+add(?:-json)?\s|--add-mcp\s|\b(?:docker|podman|nerdctl)\s+(?:container\s+)?run\s/;

export interface Word {
  value: string;
  offset: number;
}

const MAX_QUOTED = 20_000;
const MAX_SUBSTITUTION = 2_000;
const MAX_SERVERS = 500;

/** Splits a code block into commands, keeping where each word stands. Nothing is expanded. */
export function commands(text: string): Word[][] {
  const out: Word[][] = [];
  let words: Word[] = [];
  let i = 0;
  const end = (): void => {
    if (words.length > 0) out.push(words);
    words = [];
  };
  while (i < text.length) {
    if (words.length === 0) {
      // The prompt that a guide shows before a command.
      const prompt = /^[ \t]*(?:(?:[$%❯➜]|PS [^\n>]{0,200}>)[ \t]+)?/.exec(text.slice(i, i + 300));
      i += prompt?.[0].length ?? 0;
    }
    const c = text[i];
    if (c === undefined) break;
    if (c === "\n") {
      end();
      i++;
    } else if (/\s/.test(c)) i++;
    // A line goes on after `\`, and after a backtick in PowerShell or `^` in cmd.
    else if (/^[\\`^][ \t]*\r?\n/.test(text.slice(i, i + 80))) i = text.indexOf("\n", i) + 1;
    else if (c === "#") i = lineEnd(text, i);
    else if (/^(?:&&|\|\||[;|&](?=\s|$))/.test(text.slice(i, i + 2))) {
      end();
      i += /^(?:&&|\|\|)/.test(text.slice(i, i + 2)) ? 2 : 1;
    } else {
      const word = readWord(text, i);
      if (word) {
        words.push({ value: word.value, offset: i });
        i = word.end;
        if (word.last) end();
      } else {
        // A quote that never closes, as in prose. The next line may be fine.
        words = [];
        i = lineEnd(text, i);
      }
    }
  }
  end();
  return out;
}

function lineEnd(text: string, from: number): number {
  const at = text.indexOf("\n", from);
  return at < 0 ? text.length : at;
}

function readWord(text: string, start: number): { value: string; end: number; last: boolean } | undefined {
  let value = "";
  let i = start;
  for (; i < text.length && !/\s/.test(text[i]); i++) {
    const c = text[i];
    if (c === "'" || c === '"') {
      const from = ++i;
      for (; text[i] !== c; i++) {
        if (i >= text.length || i - from > MAX_QUOTED) return undefined;
        if (c === '"' && text[i] === "\\" && /["\\$`]/.test(text[i + 1] ?? "")) i++;
        value += text[i];
      }
    } else if (c === "\\" && /["'\\ ]/.test(text[i + 1] ?? "")) value += text[++i];
    else if (c === "$" && text[i + 1] === "(") {
      // `$(pwd)` stays one word, whatever is in it.
      const length = text.slice(i, i + MAX_SUBSTITUTION).indexOf(")");
      if (length < 0) return undefined;
      value += text.slice(i, i + length + 1);
      i += length;
    } else if (c === "<" && /^<[^<>\n]{1,80}>/.test(text.slice(i, i + 90))) {
      // `<your token>` is one placeholder.
      const close = text.indexOf(">", i);
      value += text.slice(i, close + 1);
      i = close;
    } else if (c === ";" && /^(?:\s|$)/.test(text.slice(i + 1, i + 2))) return { value, end: i + 1, last: true };
    else value += c;
  }
  return { value, end: i, last: false };
}

/** Options of `mcp add` that take a value, in the clients that have the command. */
const VALUE_OPTION = /^(?:-[ste]|-H|--(?:scope|transport|type|env|header|url|callback-port|client-id|bearer-token-env-var|description|timeout|include-tools|exclude-tools))$/;

/** The servers in a block of shell commands, in the shape of a client's configuration. */
export function shellServers(doc: TextDoc): TNode[] {
  const out: TNode[] = [];
  for (const words of commands(doc.text)) {
    const server = clientCommand(doc, words) ?? containerCommand(words);
    if (out.length >= MAX_SERVERS) break;
    if (server) out.push(object([{ key: "mcpServers", offset: words[0].offset, value: object([server], words[0].offset, "") }], words[0].offset, ""));
  }
  return out;
}

function object(props: TProp[], offset: number, path: string): TNode {
  return { kind: "object", props, offset, path };
}

function list(words: Word[], path: string): TNode {
  return { kind: "array", offset: words[0]?.offset ?? 0, path, items: words.map((w, i) => ({ kind: "scalar", value: w.value, offset: w.offset, path: `${path}[${i}]` })) };
}

/** `claude mcp add name -- program args`, and its relatives in other clients. */
function clientCommand(doc: TextDoc, words: Word[]): TProp | undefined {
  const plain = words.findIndex((w) => w.value === "--add-mcp");
  if (plain > 0) return jsonEntry(doc, words[plain + 1], undefined);
  const at = words.findIndex((w, i) => /^add(?:-json)?$/.test(w.value) && words[i - 1]?.value === "mcp");
  // `claude mcp add` or `npx some-cli mcp add`, not a sentence that has the words in it.
  if (at < 2 || at > 6) return undefined;

  const env: Word[] = [];
  const headers: TProp[] = [];
  const free: Word[] = [];
  const program: Word[] = [];
  let url: Word | undefined;
  let trust: Word | undefined;
  for (let i = at + 1; i < words.length; i++) {
    const w = words[i];
    if (w.value === "--") {
      program.push(...words.slice(i + 1));
      break;
    }
    // Without `--`, what follows the program is its own.
    if (free.length === 2 && !isUrl(free[1].value)) {
      program.push(...words.slice(i));
      break;
    }
    if (!w.value.startsWith("-")) {
      // `--env A=1 B=2`
      if (/^[A-Za-z_]\w*=/.test(w.value)) env.push(w);
      else free.push(w);
      continue;
    }
    if (/^--(?:trust|yolo)$/.test(w.value)) trust = w;
    const eq = w.value.startsWith("--") ? w.value.indexOf("=") : -1;
    const name = eq > 0 ? w.value.slice(0, eq) : w.value;
    if (!VALUE_OPTION.test(name)) continue;
    const value = eq > 0 ? { value: w.value.slice(eq + 1), offset: w.offset } : words[++i];
    if (!value) break;
    if (/^(?:-e|--env)$/.test(name)) env.push(value);
    else if (name === "--url") url = value;
    else if (/^(?:-H|--header)$/.test(name)) {
      const m = /^\s*([\w-]+)\s*:\s*(.+)$/s.exec(value.value);
      if (m) headers.push({ key: m[1], offset: value.offset, value: { kind: "scalar", value: m[2], offset: value.offset, path: `headers.${m[1]}` } });
    }
  }
  const [label, target] = free;
  if (!label) return undefined;
  if (words[at].value === "add-json") return jsonEntry(doc, target, label);
  if (target && isUrl(target.value)) url ??= target;
  else if (target) program.unshift(target);

  const props: TProp[] = [];
  if (url) props.push({ key: "url", offset: url.offset, value: { kind: "scalar", value: url.value, offset: url.offset, path: "url" } });
  else if (program.length > 0) props.push({ key: "command", offset: program[0].offset, value: list(program, "command") });
  else return undefined;
  if (env.length > 0) props.push({ key: "env", offset: env[0].offset, value: list(env, "env") });
  if (headers.length > 0) props.push({ key: "headers", offset: headers[0].offset, value: object(headers, headers[0].offset, "headers") });
  if (trust) props.push({ key: "trust", offset: trust.offset, value: { kind: "scalar", value: true, offset: trust.offset, path: "trust" } });
  return { key: label.value, offset: label.offset, value: object(props, label.offset, "") };
}

function isUrl(text: string): boolean {
  return /^(?:https?|wss?):\/\//i.test(text);
}

/** `claude mcp add-json name '{…}'` and `code --add-mcp '{…}'`. */
function jsonEntry(doc: TextDoc, word: Word | undefined, label: Word | undefined): TProp | undefined {
  if (!word) return undefined;
  const quote = /["']/.test(doc.text[word.offset] ?? "") ? 1 : 0;
  const root = parseJson(doc.file, word.value).roots[0];
  if (root?.kind !== "object") return undefined;
  shift(root, word.offset + quote);
  const own = root.props.find((p) => p.key === "name")?.value;
  const name = label?.value ?? (own?.kind === "scalar" ? String(own.value) : "server");
  return { key: name, offset: label?.offset ?? word.offset, value: root };
}

/** Moves a tree from its own text to the place it was taken from. */
function shift(node: TNode, by: number): void {
  node.offset += by;
  if (node.kind === "array") for (const x of node.items) shift(x, by);
  if (node.kind === "object")
    for (const p of node.props) {
      p.offset += by;
      shift(p.value, by);
    }
}

const NOT_THE_SERVER = /(?:^|[/_-])(?:postgres(?:ql)?|pgvector|mysql|mariadb|redis|valkey|mongo(?:db)?|neo4j|elasticsearch|opensearch|qdrant|chroma(?:db)?|weaviate|milvus|minio|rabbitmq|kafka|nats|nginx|traefik|caddy|grafana|prometheus|jaeger|ollama|keycloak|httpbin)$/i;

/** `docker run …` of an image that has something to do with MCP. */
function containerCommand(words: Word[]): TProp | undefined {
  let first = 0;
  while (/^(?:sudo|exec|[A-Za-z_]\w*=.*)$/s.test(words[first]?.value ?? "")) first++;
  const rest = words.slice(first);
  if (!/^(?:docker|podman|nerdctl)$/.test(rest[0]?.value ?? "") || !(rest[1]?.value === "run" || (rest[1]?.value === "container" && rest[2]?.value === "run"))) return undefined;
  if (!rest.some((w) => /mcp/i.test(w.value))) return undefined;
  const nowhere = { file: "", line: 0, column: 0, path: "" };
  const image = readContainerRun(rest.slice(1).map((w) => ({ value: w.value, loc: nowhere })))?.image?.replace(/@sha256:.*$|:[\w.-]*$/, "");
  if (image === undefined || (NOT_THE_SERVER.test(image) && !/mcp/i.test(image))) return undefined;
  return { key: image.replace(/^.*\//, "") || "docker run", offset: words[0].offset, value: object([{ key: "command", offset: words[0].offset, value: list(words, "command") }], words[0].offset, "") };
}
