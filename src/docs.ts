import { SERVER_COMMAND } from "./shell.js";
import type { Origin } from "./tree.js";

/** Files that tell people, or the assistant installing the server for them, what to put into their client. */
export function isGuide(name: string): boolean {
  return /^(?:readme|(?:llms?-)?install(?:ation)?|setup|quick-?start|getting-?started|usage|configuration|mcp|(?:mcp-?)?clients?|claude-?desktop|cursor)(?:[._-][\w.-]+)?\.mdx?$/i.test(name);
}

export interface Example {
  format: "json" | "yaml" | "toml" | "shell";
  text: string;
  /** Where the first character of `text` stands in the file. */
  origin: Origin;
  /** The words before it say not to do this. */
  warned: boolean;
}

const CLIENT_CONFIG = /mcpServers|mcp_servers|context_servers|"servers"\s*:|"mcp"\s*:|^extensions:\s*$/m;
const WARNS =
  /\b(?:insecure|unsafe|vulnerable|malicious|not recommended|do(?:es)? not (?:use|do|copy)|don['’]t (?:use|do|copy)|never (?:use|do)|avoid (?:this|using)|bad example|anti-?pattern|incorrect|wrong)\b|❌|🚫|不安全|不推荐|不要(?:这样|使用)|错误(?:示例|写法|做法)|反例|恶意/i;
const MAX_EXAMPLES = 2000;

const SHELL = /^(?:|text|txt|plain|plaintext|sh|bash|zsh|fish|shell|console|terminal|shell-?session|sh-session|cmd|bat|batch|powershell|pwsh|ps1?)$/;

/** The fenced code blocks that hold a client configuration, or a command that adds or starts a server. */
export function examples(text: string): Example[] {
  const out: Example[] = [];
  const lines = text.split("\n");
  let before: string[] = [];
  for (let i = 0; i < lines.length && out.length < MAX_EXAMPLES; i++) {
    // Lists indent a fence, and quotes put `>` before it.
    const open = /^((?:[ \t]|>)*)(`{3,}|~{3,})[ \t]*([\w+-]*)[^`]*$/.exec(lines[i]);
    if (!open) {
      const line = lines[i].trim();
      // A heading starts something new.
      if (/^#{1,6}\s/.test(line)) before = [];
      if (line !== "") before.push(line);
      if (before.length > 3) before.shift();
      continue;
    }
    const [, indent, fence, lang] = open;
    const body: string[] = [];
    const start = i + 1;
    const close = new RegExp(`^(?:[ \\t]|>)*${fence[0]}{${fence.length},}\\s*$`);
    for (i++; i < lines.length && !close.test(lines[i]); i++) body.push(lines[i].slice(sharedIndent(lines[i], indent.length)));
    const example = readBlock(lang.toLowerCase(), body.join("\n"), { line: start, column: indent.length });
    if (example) out.push({ ...example, warned: WARNS.test(before.join("\n")) || WARNS.test(body.slice(0, 2).filter((x) => /^\s*(?:\/\/|#)/.test(x)).join("\n")) });
    before = [];
  }
  return out;
}

function sharedIndent(line: string, width: number): number {
  let n = 0;
  while (n < width && /[ \t>]/.test(line[n] ?? "")) n++;
  return n;
}

function readBlock(lang: string, text: string, origin: Origin): Omit<Example, "warned"> | undefined {
  const start = text.replace(/^(?:\s*(?:\/\/|#)[^\n]*\n)+/, "").trimStart();
  const shell = SHELL.test(lang) && SERVER_COMMAND.test(text) ? ({ format: "shell", text, origin } as const) : undefined;
  // `claude mcp add-json` has a configuration inside a command.
  if (!CLIENT_CONFIG.test(text) || (shell && !/^["{[]/.test(start))) return shell;
  if (start.startsWith("{")) return { format: "json", text, origin };
  // `"mcpServers": { … }` without the braces around it.
  if (/^"[\w.]+"\s*:/.test(start)) return { format: "json", text: `{\n${text}\n}`, origin: { line: origin.line - 1, column: origin.column } };
  if (lang === "toml" || /^\[/.test(start)) return { format: "toml", text, origin };
  if (/^ya?ml$/.test(lang)) return { format: "yaml", text, origin };
  return undefined;
}
