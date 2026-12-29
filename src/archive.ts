import path from "node:path";
import zlib from "node:zlib";

const BLOCK = 512;
const MAX_NAME = 1000;
const MAX_DEPTH = 30;

/**
 * The files of a packed chart by their path below the chart's own folder, as Helm sees them.
 * A link is an empty file there. Nothing is written to disk, and nothing in it is run.
 * `spent` is told how much was unpacked, also when that led to nothing.
 */
export function readChartArchive(packed: Buffer, most: number, spent: (bytes: number) => void): Map<string, Buffer> {
  if (packed[0] !== 0x1f || packed[1] !== 0x8b) throw new Error("not a gzip archive");
  let tar: Buffer;
  try {
    tar = zlib.gunzipSync(packed, { maxOutputLength: most });
  } catch (e) {
    spent(most);
    throw new Error((e as NodeJS.ErrnoException).code === "ERR_BUFFER_TOO_LARGE" ? `larger than ${Math.ceil(most / 1024 / 1024)} MB when unpacked` : "damaged archive");
  }
  spent(tar.length);
  const files = new Map<string, Buffer>();
  for (const { name, data } of entries(tar)) {
    if (name.length > MAX_NAME || name.split(/[\\/]/).length > MAX_DEPTH) throw new Error("it has a file with a path that is too long");
    const inside = path.posix.normalize(name.replace(/\\/g, "/").split("/").slice(1).join("/"));
    if (inside === "." || inside === ".." || inside.startsWith("../")) throw new Error("it has files outside the chart's folder");
    // Which of the two counts depends on who reads it.
    if (files.has(inside)) throw new Error(`it holds ${inside.slice(0, 200)} twice`);
    files.set(inside, data);
  }
  if (!files.has("Chart.yaml")) throw new Error("no Chart.yaml in it");
  return files;
}

/** The ordinary files of a tar archive, with the long names that GNU tar and pax write in front of them. */
function* entries(tar: Buffer): Generator<{ name: string; data: Buffer }> {
  let longName: string | undefined;
  let longSize: number | undefined;
  for (let at = 0; at < tar.length; ) {
    if (at + BLOCK > tar.length) throw new Error("damaged archive");
    const head = tar.subarray(at, at + BLOCK);
    if (head[0] === 0 && head.every((b) => b === 0)) return;
    if (!hasRightSum(head)) throw new Error("damaged archive");
    const type = String.fromCharCode(head[156]);
    // Links, folders and devices have no contents, whatever they say.
    const size = /[1-6]/.test(type) ? 0 : (longSize ?? number(head.subarray(124, 136)));
    const start = at + BLOCK;
    if (!(size >= 0) || start + size > tar.length) throw new Error("damaged archive");
    const data = tar.subarray(start, start + size);
    at = start + Math.ceil(size / BLOCK) * BLOCK;
    if (at > tar.length) throw new Error("damaged archive");
    if (type === "L") longName = text(data);
    else if (type === "x") {
      const more = records(data);
      longName = more.get("path") ?? longName;
      const given = more.get("size");
      longSize = given === undefined ? undefined : /^\d{1,15}$/.test(given) ? Number(given) : NaN;
    } else if (type !== "g" && type !== "K") {
      // The place of the prefix is used for something else in GNU's own format.
      const prefix = head.toString("latin1", 257, 263) === "ustar\0" ? text(head.subarray(345, 500)) : "";
      const name = longName ?? (prefix === "" ? "" : `${prefix}/`) + text(head.subarray(0, 100));
      longName = longSize = undefined;
      if (type === "S") throw new Error("it has a sparse file");
      if (type !== "5" && !name.endsWith("/")) yield { name, data };
    }
  }
}

function text(field: Buffer): string {
  const end = field.indexOf(0);
  return field.toString("utf8", 0, end < 0 ? field.length : end);
}

/** Octal digits, or the bytes of a number too large for them. */
function number(field: Buffer): number {
  if (field[0] & 0x80) return field.subarray(1).reduce((n, b) => n * 256 + b, field[0] & 0x7f);
  const digits = text(field).trim();
  return /^[0-7]+$/.test(digits) ? parseInt(digits, 8) : digits === "" ? 0 : NaN;
}

function hasRightSum(head: Buffer): boolean {
  let sum = 0;
  let signed = 0;
  for (let i = 0; i < BLOCK; i++) {
    const b = i >= 148 && i < 156 ? 32 : head[i];
    sum += b;
    signed += b > 127 ? b - 256 : b;
  }
  const said = number(head.subarray(148, 156));
  return said === sum || said === signed;
}

/** `30 mtime=1700000000.123456789`, where the number is the length of the line. */
function records(data: Buffer): Map<string, string> {
  const out = new Map<string, string>();
  for (let at = 0; at < data.length; ) {
    const space = data.indexOf(32, at);
    const length = space < 0 || space - at > 10 ? NaN : Number(data.toString("latin1", at, space));
    if (!(length > space - at + 1) || at + length > data.length) throw new Error("damaged archive");
    const line = data.toString("utf8", space + 1, at + length - 1);
    const eq = line.indexOf("=");
    if (eq > 0) out.set(line.slice(0, eq), line.slice(eq + 1));
    at += length;
  }
  return out;
}
