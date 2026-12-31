/** Strings in JSON and lines elsewhere are cut or left out beyond this. */
const MAX_STRING = 2000;
const MAX_LINE = 20_000;

/**
 * What is left of a file without padding: blank space, comments and very long strings.
 * Undefined when more than `most` characters are left. It only serves to find out what a file that is too large to be read is about, since the places in it are no longer right.
 */
export function squeeze(name: string, text: string, most: number): string | undefined {
  if (/\.(?:json|jsonc|json5)$/i.test(name)) return squeezeJson(text, most);
  const comments = !/\.mdx?$/i.test(name);
  const out: string[] = [];
  let last: string | undefined;
  let left = most;
  for (let at = 0; at < text.length; ) {
    const newline = text.indexOf("\n", at);
    const end = newline < 0 ? text.length : newline;
    let line = end - at > MAX_LINE ? shorten(text.slice(at, end)) : text.slice(at, end).trimEnd();
    at = end + 1;
    if (line === "" || (comments && line.trimStart().startsWith("#"))) continue;
    // The same line again adds nothing to what the file is about.
    if (line === last) continue;
    last = line;
    if (line.length > MAX_LINE) line = "";
    if ((left -= line.length + 1) < 0) return undefined;
    out.push(line);
  }
  return out.join("\n");
}

/** A line that is long because of the space in it. A pattern would run out of stack on millions of spaces in a row. */
function shorten(line: string): string {
  const out: string[] = [];
  let from = 0;
  const end = line.trimEnd().length;
  for (let at = 0; at < end; at++) {
    if (!isBlank(line, at)) continue;
    const start = at;
    while (at + 1 < end && isBlank(line, at + 1)) at++;
    if (at - start < 63) continue;
    out.push(line.slice(from, start), " ");
    from = at + 1;
  }
  out.push(line.slice(from, end));
  return out.join("");
}

function isBlank(text: string, at: number): boolean {
  const c = text.charCodeAt(at);
  return c === 32 || c === 9;
}

function squeezeJson(text: string, most: number): string | undefined {
  const out: string[] = [];
  let from = 0;
  let at = 0;
  let left = most;
  const skip = (to: number): void => {
    if (at > from && (left -= at - from) >= 0) out.push(text.slice(from, at));
    from = at = to;
  };
  const end = text.length;
  while (at < end && at - from <= left) {
    const c = text.charCodeAt(at);
    if (c === 34) {
      const start = ++at;
      while (at < end && at - start < MAX_STRING && text.charCodeAt(at) !== 34) at += text.charCodeAt(at) === 92 ? 2 : 1;
      if (at < end && text.charCodeAt(at) !== 34) {
        let close = at;
        while (close < end && text.charCodeAt(close) !== 34) close += text.charCodeAt(close) === 92 ? 2 : 1;
        skip(Math.min(close, end));
      }
      at++;
    } else if (c === 32 || c === 9 || c === 10 || c === 13) {
      let to = at + 1;
      while (to < end && (text.charCodeAt(to) <= 32)) to++;
      // One space stays, and a short run is not worth a cut.
      if (to - at > 8) {
        at++;
        skip(to);
      } else at = to;
    } else if (c === 47 && (text.charCodeAt(at + 1) === 47 || text.charCodeAt(at + 1) === 42)) {
      const line = text.charCodeAt(at + 1) === 47;
      const found = text.indexOf(line ? "\n" : "*/", at + 2);
      skip(found < 0 ? end : found + (line ? 0 : 2));
    } else at++;
  }
  if (at < end) return undefined;
  at = end;
  skip(end);
  return left < 0 ? undefined : out.join("");
}
