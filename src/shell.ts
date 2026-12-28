import { readContainerRun } from "./container.js";
import { parseJson, type TextDoc, type TNode, type TProp } from "./tree.js";

/** Blocks worth splitting: a command that adds or starts a server has one of these somewhere. */
export const SERVER_COMMAND = /mcp|modelcontextprotocol|supergateway|0\.0\.0\.0|\bno-?_?auth\b|\b(?:docker|podman|nerdctl)\s+(?:container\s+)?run\s|transport/i;

export interface Word {
  value: string;
  offset: number;
}

const MAX_QUOTED = 20_000;
const MAX_SUBSTITUTION = 2_000;
const MAX_EXPORTED = 200;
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
export function shellServers(doc: TextDoc, inMcpProject = false): TNode[] {
  const out: TNode[] = [];
  const exported = new Map<string, Word>();
  for (const words of commands(doc.text)) {
    const set = exports(words);
    if (set) {
      for (const w of set) if (exported.size < MAX_EXPORTED) exported.set(w.value.split("=")[0], w);
      continue;
    }
    const server = clientCommand(doc, words) ?? containerCommand(words) ?? startCommand(words, [...exported.values()], inMcpProject);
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

/** `export A=1`, `set A=1` and `$env:A = "1"` hold for the commands after them. */
function exports(words: Word[]): Word[] | undefined {
  const [first, second, third] = words;
  if (/^(?:export|set|setx)$/.test(first.value)) return words.slice(1).filter((w) => /^[A-Za-z_]\w*=/.test(w.value));
  const m = /^\$env:([A-Za-z_]\w*)(?:=([\s\S]*))?$/i.exec(first.value);
  if (m) {
    const value = m[2] ?? (second?.value === "=" ? third?.value : second?.value.replace(/^=/, ""));
    return value === undefined ? [] : [{ value: `${m[1]}=${value}`, offset: first.offset }];
  }
  return words.every((w) => /^[A-Za-z_]\w*=/.test(w.value)) ? words : undefined;
}

/** Starts another program: `npx`, `uv run`, `python -m`. */
const LAUNCHER = /^(?:npx|bunx|uvx|pipx|pnpx|pnpm|yarn|npm|bun|uv|poetry|pdm|hatch|rye|python[\d.]*|py|node|deno|tsx|ts-node|go|cargo|dotnet|java|sudo|env|exec|nohup|time|cross-env)$/;
const LAUNCHER_WORD = /^(?:run|dlx|exec|x|tool)$/;
const LAUNCHER_VALUE = /^(?:--from|--with|--python|--package|--directory|--project|--env-file|--extra|--group|-p|-C|--bin|--index-url)$/;

/** The program a line starts, past its launchers, and the words after it. */
function program(words: Word[]): { name: string; rest: string[] } | undefined {
  let i = 0;
  let launched = false;
  for (; i < words.length; i++) {
    const w = words[i].value;
    if (/^[A-Za-z_]\w*=/.test(w)) continue;
    if (LAUNCHER.test(w.replace(/^.*[\\/]/, "").replace(/\.exe$/i, "")) || (launched && LAUNCHER_WORD.test(w))) launched = true;
    else if (launched && LAUNCHER_VALUE.test(w)) i++;
    else if (!launched || !w.startsWith("-")) break;
  }
  return i < words.length ? { name: words[i].value, rest: words.slice(i + 1).map((w) => w.value) } : undefined;
}

/** What a line of a guide often starts that is no server. Shells are left out as well: what they run is somewhere else. */
const NOT_A_SERVER =
  /client|(?:^|[-_.])tests?(?:[-_.]|$)|^create-|^(?:docker|podman|nerdctl|docker-compose|(?:ba|z|da|fi|k)?sh|pwsh|powershell|cmd|mv|cp|ln|rm|cat|echo|printf|chmod|chown|mkdir|touch|tee|sed|awk|grep|find|ls|cd|source|open|curl|wget|http|https|git|gh|brew|apt|apt-get|dnf|yum|apk|pacman|choco|scoop|winget|pip|pip3|make|just|psql|mysql|redis-cli|kubectl|helm|terraform|systemctl|launchctl|journalctl|ssh|scp|jq|openssl|claude|codex|gemini|cursor|code|locust|pytest|vitest|jest|tsc|eslint)$/i;

/** Subcommands that manage something and do not serve. */
const MANAGES =
  /^(?:install|uninstall|add|remove|rm|list|ls|login|logout|config|configure|init|setup|test|call|tools|inspect|update|upgrade|version|help|register|unregister|status|stop|doctor|auth|build|publish|deploy|validate|check|export|import|connect|get|set|show|create|new|logs|search|query|token|key|keys|lint|typecheck|clean|migrate|plugin|plugins|skill|skills)$/;
/** `acme-mcp listens on 0.0.0.0` is a sentence. */
const PROSE = /^(?:is|are|was|will|can|has|listens|listening|runs|running|starts|started|starting|binds|bound|uses|serves|on|at|the|and|or|for|to|with|->|→|—|–|-|=|\|)$/i;
const NETWORK_TRANSPORT = /^--?(?:mcp-?|output-?|server-?)?transport(?:=|$)/i;

/** `npx some-mcp --port 8000`, `HOST=0.0.0.0 node dist/server.js`: a server started by hand. */
function startCommand(words: Word[], exported: Word[], inMcpProject: boolean): TProp | undefined {
  const found = program(words);
  // Log lines and tables stand in the same kind of block.
  if (!found || !/^[\w.@~$%{}/\\:+<>-]*[\w}>]$/.test(found.name) || /^(?:[A-Z]+$|\d)/.test(found.name)) return undefined;
  if (PROSE.test(found.rest[0] ?? "")) return undefined;
  const { name, rest } = found;
  const bare = rest.filter((w) => /^[\w.@/:-]+$/.test(w) && !w.startsWith("-"));
  const leading = rest.slice(0, 2).filter((w) => !w.startsWith("-"));
  const short = name.replace(/^.*[\\/]/, "").replace(/\.exe$/i, "");
  if (leading.some((w) => MANAGES.test(w)) || MANAGES.test(short) || NOT_A_SERVER.test(short)) return undefined;
  // The `mcp` tool of the Python SDK serves with these two; other tools of that name are clients.
  if (short === "mcp" && !/^(?:run|dev)$/.test(rest[0] ?? "")) return undefined;
  const all = words.map((w) => w.value);
  // `mcp-remote https://…` is the client's end.
  if (/remote$/i.test(name.replace(/(.)@[\w.^~-]+$/, "$1")) && rest.some(isUrl)) return undefined;
  // The inspector is started to look at a server elsewhere. It matters when its own door is open.
  if (/inspector/i.test(name) && !all.concat(exported.map((w) => w.value)).some((w) => /OMIT_AUTH|0\.0\.0\.0/.test(w))) return undefined;
  const named = /mcp|^@modelcontextprotocol\//i.test(name) || leading.some((w) => /mcp/i.test(w)) || all.some((w) => /(?:^|_)MCP_\w+=/.test(w.slice(0, 100)));
  const script = /[\\/]|\.(?:[cm]?[jt]s|py)$/.test(name) && !name.startsWith("@") && !/:\/\//.test(name);
  const opens = all.some((w) => /0\.0\.0\.0|\[::\]|^--?\w*-?(?:host|bind|listen)|no-?_?auth|_AUTH\w*=/i.test(w));
  if (!named && !rest.some((w) => NETWORK_TRANSPORT.test(w)) && !(inMcpProject && opens && (script || bare.some((w) => /^[\w.]+:\w+$/.test(w))))) return undefined;
  const label = name.replace(/(.)@[\w.^~-]+$/, "$1").replace(/^.*[\\/](?=[^\\/]+$)/, "");
  const props: TProp[] = [{ key: "command", offset: words[0].offset, value: list(words, "command") }];
  if (exported.length > 0) props.push({ key: "env", offset: exported[0].offset, value: list(exported, "env") });
  return { key: label, offset: words[0].offset, value: object(props, words[0].offset, "") };
}
