/** The text of a file. Editors on Windows put a byte order mark in front, or write UTF-16. */
export function decode(bytes: Buffer): string {
  let text: string;
  if (bytes[0] === 0xff && bytes[1] === 0xfe) text = bytes.toString("utf16le");
  else if (bytes[0] === 0xfe && bytes[1] === 0xff) text = Buffer.from(bytes.subarray(0, bytes.length & ~1)).swap16().toString("utf16le");
  else text = bytes.toString("utf8");
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}
