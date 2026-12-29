import zlib from "node:zlib";
import { isEnvFile } from "./env.js";

const MAX_ENTRY = 2 * 1024 * 1024;
/** All env files of a bundle together. */
const MAX_ENV = 8 * 1024 * 1024;
const MAX_ENV_FILES = 200;
/** Packages that came along. Their test data is not the author's. */
const PACKAGES = /(?:^|\/)(?:node_modules|site-packages|\.?venv|__pycache__)\//;

export interface PackedFile {
  name: string;
  text?: string;
  /** Why there is no text. */
  problem?: string;
}

export interface Bundle {
  manifest: string;
  envFiles: PackedFile[];
}

interface Entry {
  twice: boolean;
  method: number;
  encrypted: boolean;
  packed: number;
  local: number;
}

/**
 * Takes manifest.json and the env files out of an .mcpb file, which is a zip archive.
 * Nothing is written to disk, and no other entry is unpacked.
 */
export function readBundle(zip: Buffer): Bundle {
  const entries = readIndex(zip);
  const manifest = entries.get("manifest.json");
  if (!manifest) throw new Error("no manifest.json in the archive");
  const envFiles: PackedFile[] = [];
  let left = MAX_ENV;
  for (const [name, entry] of entries) {
    if (name === "manifest.json") continue;
    if (envFiles.length >= MAX_ENV_FILES || left <= 0) {
      envFiles.push({ name, problem: "more env files than are read" });
      break;
    }
    try {
      if (entry.twice) throw new Error("the archive holds it twice");
      const data = unpack(zip, entry, Math.min(MAX_ENTRY, left));
      left -= data.length;
      envFiles.push({ name, text: data.toString("utf8") });
    } catch (e) {
      // What it took to find out counts as well.
      left -= (e as NodeJS.ErrnoException).code === "ERR_BUFFER_TOO_LARGE" ? MAX_ENTRY : 0;
      envFiles.push({ name, problem: e instanceof Error ? e.message : String(e) });
    }
  }
  return { manifest: unpack(zip, manifest, MAX_ENTRY).toString("utf8"), envFiles };
}

/** Where the entries are that matter here. */
function readIndex(zip: Buffer): Map<string, Entry> {
  const min = Math.max(0, zip.length - 22 - 65_535);
  let end = -1;
  for (let i = zip.length - 22; i >= min; i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new Error("not a zip archive");
  const total = zip.readUInt16LE(end + 10);
  let at = zip.readUInt32LE(end + 16);
  const found = new Map<string, Entry>();
  for (let n = 0; n < total; n++) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) throw new Error("damaged zip archive");
    const nameLength = zip.readUInt16LE(at + 28);
    const name = zip
      .toString("utf8", at + 46, at + 46 + nameLength)
      .replace(/\\/g, "/")
      .replace(/^(?:\.?\/+)+/, "");
    if (name === "manifest.json" || (isEnvFile(name.slice(name.lastIndexOf("/") + 1)) && !PACKAGES.test(name))) {
      // Two entries with one name can show one file to a scanner and another to the client.
      const twice = found.has(name);
      if (twice && name === "manifest.json") throw new Error("the archive holds manifest.json twice");
      found.set(name, { twice, method: zip.readUInt16LE(at + 10), encrypted: (zip.readUInt16LE(at + 8) & 1) === 1, packed: zip.readUInt32LE(at + 20), local: zip.readUInt32LE(at + 42) });
    }
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return found;
}

function unpack(zip: Buffer, { method, encrypted, packed, local }: Entry, most: number): Buffer {
  if (local + 30 > zip.length || zip.readUInt32LE(local) !== 0x04034b50) throw new Error("damaged zip archive");
  if (encrypted) throw new Error("encrypted");
  if (method !== 0 && method !== 8) throw new Error(`packed with compression method ${method}`);
  const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
  const data = zip.subarray(start, start + packed);
  if (method === 8) {
    try {
      return zlib.inflateRawSync(data, { maxOutputLength: most });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ERR_BUFFER_TOO_LARGE") throw e;
    }
  } else if (data.length <= most) return data;
  throw Object.assign(new Error(most < MAX_ENTRY ? "more env files than are read" : `larger than ${MAX_ENTRY / 1024 / 1024} MB`), { code: "ERR_BUFFER_TOO_LARGE" });
}
