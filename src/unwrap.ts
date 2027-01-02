import type { Arg } from "./types.js";

/** Splits a command line the way a shell would, without expanding anything. */
export function splitCommand(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote = "";
  let has = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = "";
      else if (c === "\\" && quote === '"' && i + 1 < line.length) cur += line[++i];
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      has = true;
    } else if (c === "\\" && i + 1 < line.length && /["'\\ ]/.test(line[i + 1])) {
      cur += line[++i];
      has = true;
    } else if (/\s/.test(c)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += c;
      has = true;
    }
  }
  if (has || cur) out.push(cur);
  return out;
}

/**
 * Puts spaces around what stands between two commands outside quotes, so `a&&b` and `(a)` are commands of their own.
 * `$(pwd)` stays one word, and `2>&1` is no end of a command.
 */
function spaceOperators(line: string): string {
  return line.replace(/"(?:[^"\\]|\\[^])*"|'[^']*'|\\[^]|\$\([^()\s]*\)|`[^`\s]*`|&&|\|[|&]?|\d?[<>]&|&>|&|[;\n]|(?<![^\s;|&(])\(|\)/g, (m) =>
    m === "\n" || m === "(" ? " ; " : m === ")" ? " ) " : m === "|&" ? " | " : /^[&|;]/.test(m) && m !== "&>" ? ` ${m} ` : m
  );
}

const SHELL_STEP = /^(?:cd|echo|mkdir|sleep|set|source|\.|true|printf|test|wait|trap)$/;
/** `if a; then b; fi`, `{ a; }` */
const IN_FRONT = /^(?:if|elif|then|else|fi|while|until|do|done|esac|!|[{}])$/;

/** One command line can start several programs: `cd /srv && server --port 1`. */
export function splitChain(words: Arg[]): Arg[][] {
  const parts: Arg[][] = [[]];
  for (const w of words) {
    if (/^(?:&&|\|\||;|\||&)$/.test(w.value)) parts.push([]);
    else if (w.value.length > 1 && w.value.endsWith(";")) {
      parts[parts.length - 1].push({ ...w, value: w.value.slice(0, -1) });
      parts.push([]);
    } else parts[parts.length - 1].push(w);
  }
  return parts
    .map((p) => {
      let at = 0;
      while (at < p.length && IN_FRONT.test(p[at].value)) at++;
      return p.slice(p[at]?.value === "export" ? at + 1 : at);
    })
    .filter((p) => p.length > 0 && !SHELL_STEP.test(p[0].value));
}

/** The name of a program, past its folder and the ending that Windows gives it. */
export function programName(word: string): string {
  return word.replace(/^.*[\\/]/s, "").replace(/\.(?:exe|cmd)$/i, "");
}

const SHELL = /^(?:ba|z|da|a|k|mk|c|tc|fi|rba)?sh$/;
const POWERSHELL = /^(?:powershell|pwsh)$/i;
const ENCODED = /^[-/]e(?:nc?|nco\w*|c)?$/i;
/** Programs that read a command line after `-c` and are no shells. */
const TAKES_LINE = /^(?:su|runuser|script|flock|npx|npm|pnpm|bunx)$/;

/** The words of a line that a shell runs. What closes a `(` is no argument. */
export function shellWords(line: string): string[] {
  return splitCommand(spaceOperators(line)).filter((w) => w !== ")");
}

/** What `$( … )`, backticks and `<( … )` run in a line that a shell reads, also inside double quotes. */
export function substitutions(line: string): string[] {
  const out: string[] = [];
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "\\") i++;
    else if (c === '"') quoted = !quoted;
    else if (c === "'" && !quoted) {
      const end = line.indexOf("'", i + 1);
      if (end < 0) break;
      i = end;
    } else if (c === "`") {
      let end = i + 1;
      while (end < line.length && line[end] !== "`") end += line[end] === "\\" ? 2 : 1;
      out.push(line.slice(i + 1, end).replace(/\\([`$\\])/g, "$1"));
      i = end;
    } else if (line[i + 1] === "(" && (c === "$" || (!quoted && (c === "<" || c === ">")))) {
      const end = closing(line, i + 2);
      out.push(line.slice(i + 2, end));
      i = end;
    }
  }
  return out;
}

/** Where the bracket closes that was opened before `from`, or the end. */
function closing(line: string, from: number): number {
  let open = 1;
  let quoted = false;
  for (let i = from; i < line.length; i++) {
    const c = line[i];
    if (c === "\\") i++;
    else if (c === '"') quoted = !quoted;
    else if (c === "'" && !quoted) {
      const end = line.indexOf("'", i + 1);
      if (end < 0) return line.length;
      i = end;
    } else if (c === "(") open++;
    else if (c === ")" && --open === 0) return i;
  }
  return line.length;
}

/** A command line inside a command: which words of the command lead to it, and its own. */
export interface Inner {
  /** Where it starts. What is in front of it belongs to another program. */
  at: number;
  /** The word that holds the line. */
  line: number;
  words: string[];
  /** Lines that run while it does. */
  also: string[];
}

function plain(at: number, line: number, words: string[], source: string[]): Inner {
  return { at, line, words, also: source.flatMap(substitutions) };
}

/** `sh -c "server --host 0.0.0.0"` hides the real command in one word, also behind `tini --` or `docker run image`. */
export function innerCommand(words: string[]): Inner | undefined {
  // What the first of a kind does not find behind it, the next one does not find either.
  let windows = true;
  let other = true;
  for (let at = 0; at < words.length; at++) {
    const name = programName(words[at]);
    if (POWERSHELL.test(name)) {
      if (windows) {
        const line = words.findIndex((w, i) => i > at && /^[-/]c(?:ommand)?$/i.test(w)) + 1;
        if (line > 0 && line < words.length) return plain(at, line, splitCommand(words.slice(line).join(" ")), words.slice(line));
        const code = encodedAt(words, at);
        if (code !== undefined) return plain(at, code, splitCommand(decoded(words[code])), [decoded(words[code])]);
      }
      windows = false;
      // Without an option, Windows PowerShell takes the rest as a command.
      if (/\s/.test(words[at + 1] ?? "")) return plain(at, at + 1, splitCommand(words.slice(at + 1).join(" ")), words.slice(at + 1));
    } else if (SHELL.test(name)) {
      // `bash -e -o pipefail -c "…"`
      let i = at + 1;
      while (i < words.length && /^[-+]/.test(words[i]) && !/^-\w*c$/.test(words[i])) i += /^[-+]\w*[oO]$|^--(?:rcfile|init-file)$/.test(words[i]) ? 2 : 1;
      const line = words[i + 1] === "--" ? i + 2 : i + 1;
      if (/^-\w*c$/.test(words[i] ?? "") && line < words.length) return plain(at, line, withParameters(shellWords(words[line]), words.slice(line + 1)), [words[line]]);
      at = Math.max(at, i - 1);
    } else if (TAKES_LINE.test(name) && other) {
      const line = words.findIndex((w, i) => i > at && /^(?:-\w*c|--c(?:all|ommand))$/.test(w) && /\s/.test(words[i + 1] ?? "")) + 1;
      if (line > 0) return plain(line, line, shellWords(words[line]), [words[line]]);
      other = false;
    }
  }
  return undefined;
}

/** `sh -c 'exec "$@"' sh server --host 0.0.0.0`. Each is put in once, since a line can ask for it any number of times. */
function withParameters(line: string[], given: string[]): string[] {
  if (given.length === 0) return line;
  const used = new Set<string>();
  return line.flatMap((w) => {
    const name = /^\$\{?(\d|[@*])\}?$/.exec(w)?.[1];
    if (name === undefined || used.has(name)) return [w];
    used.add(name);
    return /\d/.test(name) ? given.slice(+name, +name + 1) : given.slice(1);
  });
}

function encodedAt(words: string[], shell: number): number | undefined {
  const at = words.findIndex((w, i) => i > shell && ENCODED.test(w));
  return at > 0 && at + 1 < words.length ? at + 1 : undefined;
}

function decoded(word: string): string {
  return Buffer.from(word, "base64").toString("utf16le");
}

/** What `-EncodedCommand` hides, as text. */
export function encodedCommand(words: string[]): string | undefined {
  const shell = words.findIndex((w) => POWERSHELL.test(programName(w)));
  const at = shell < 0 ? undefined : encodedAt(words, shell);
  return at === undefined ? undefined : decoded(words[at]);
}

/** Programs that are given whole command lines: behind which option, or as any word. */
const TAKES_LINES = new Map<string, RegExp | undefined>([
  ["supergateway", /^--stdio$/],
  ["nodemon", /^(?:-x|--exec)$/],
  ["concurrently", undefined],
  ["conc", undefined],
  ["start-server-and-test", undefined]
]);

/** `supergateway --stdio "npx server /"`, `concurrently "server --port 1" "tsc -w"`: the words that are command lines. */
export function heldLines(words: Arg[]): { lines: Arg[]; gateway: boolean } {
  const at = words.findIndex((w) => w.value.length < 200 && TAKES_LINES.has(heldName(w.value)));
  if (at < 0) return { lines: [], gateway: false };
  const option = TAKES_LINES.get(heldName(words[at].value));
  const out: Arg[] = [];
  for (let i = at + 1; i < words.length; i++) {
    const { value, loc } = words[i];
    const eq = option && value.startsWith("--") ? value.indexOf("=") : -1;
    if (eq > 0 && option?.test(value.slice(0, eq))) out.push({ value: value.slice(eq + 1), loc });
    else if (option ? option.test(words[i - 1].value) : !value.startsWith("-") && /\s/.test(value)) out.push(words[i]);
  }
  return { lines: out, gateway: heldName(words[at].value) === "supergateway" };
}

/** `supergateway@3.4.0` */
export function heldName(word: string): string {
  return programName(word).replace(/(.)@[^@]*$/, "$1");
}

/** Programs that start the one behind them: how many words they take for themselves, and the options that have a value. */
const STARTERS = new Map<string, [number, RegExp]>([
  ["exec", [0, /^-a$/]],
  ["command", [0, /^$/]],
  ["nohup", [0, /^$/]],
  ["setsid", [0, /^$/]],
  ["time", [0, /^-[fo]$/]],
  ["nice", [0, /^-n$/]],
  ["ionice", [0, /^-[cn]$/]],
  ["stdbuf", [0, /^-[ioe]$/]],
  ["tini", [0, /^-[pe]$/]],
  ["tini-static", [0, /^-[pe]$/]],
  ["dumb-init", [0, /^(?:-r|--rewrite)$/]],
  ["catatonit", [0, /^$/]],
  ["xvfb-run", [0, /^-[nefpsw]$/]],
  ["timeout", [1, /^(?:-[ks]|--kill-after|--signal)$/]],
  ["gosu", [1, /^$/]],
  ["su-exec", [1, /^$/]],
  ["env", [0, /^(?:-[uC]|--unset|--chdir)$/]],
  ["cross-env", [0, /^$/]],
  ["sudo", [0, /^(?:-[ugpCDhrtTRU]|--(?:user|group|prompt|chdir|host|chroot))$/]],
  ["doas", [0, /^-[uC]$/]]
]);

/** Where the program stands that the one at `at` is there to start. The same place when it is not there for that. */
export function pastStarter(words: Arg[], at: number): number {
  const starter = STARTERS.get(programName(words[at].value));
  if (!starter) return at;
  let i = at + 1;
  while (i < words.length && /^-./.test(words[i].value)) {
    if (words[i].value === "--") {
      i++;
      break;
    }
    i += starter[1].test(words[i].value) ? 2 : 1;
  }
  return Math.min(i + starter[0], words.length);
}

/** `cmd /d /s /c "…"`: where the line of the Windows shell starts. */
export function pastCmd(words: Arg[], at: number): number {
  if (!/^cmd$/i.test(programName(words[at].value))) return at;
  for (let i = at + 1; i < words.length && /^\/[a-z]/i.test(words[i].value); i++) if (/^\/[ckr]$/i.test(words[i].value)) return i + 1;
  return at;
}

/** The line in the one word that is left after `cmd /c`, unless that is the path of a program. */
export function cmdLine(word: string): string[] | undefined {
  return /[\s&|]/.test(word.trim()) && !/^(?:[A-Za-z]:)?[\\/][^"&|]*\.(?:exe|cmd|bat)$/i.test(word.trim()) ? shellWords(word) : undefined;
}
