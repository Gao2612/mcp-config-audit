import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { isCredentialFile, isKeyFile } from "./credentials.js";
import { decode } from "./decode.js";
import { isEnvFile } from "./env.js";

const MAX_ENTRY = 2 * 1024 * 1024;
/** All of these files together. */
const MAX_TEXT = 8 * 1024 * 1024;
const MAX_FILES = 200;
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
  /** Private keys and the like. */
  credentialFiles: PackedFile[];
}

interface Entry {
  twice: boolean;
  method: number;
  encrypted: boolean;
  packed: number;
  local: number;
}

/**
 * Takes manifest.json, the env files and the files for credentials out of an .mcpb file, which is a zip archive.
 * Nothing is written to disk, and no other entry is unpacked.
 */
export function readBundle(zip: Buffer): Bundle {
  const entries = readIndex(zip);
  const manifest = entries.get("manifest.json");
  if (!manifest) throw new Error("no manifest.json in the archive");
  const envFiles: PackedFile[] = [];
  const credentialFiles: PackedFile[] = [];
  let left = MAX_TEXT;
  let files = 0;
  for (const [name, entry] of entries) {
    if (name === "manifest.json") continue;
    const base = name.slice(name.lastIndexOf("/") + 1);
    const out = isEnvFile(base) ? envFiles : credentialFiles;
    if (++files > MAX_FILES || left <= 0) {
      out.push({ name, problem: "more env files and keys than are read" });
      break;
    }
    try {
      if (entry.twice) throw new Error("the archive holds it twice");
      const data = unpack(zip, entry, Math.min(MAX_ENTRY, left));
      left -= data.length;
      out.push({ name, text: decode(data) });
    } catch (e) {
      const tooLarge = (e as NodeJS.ErrnoException).code === "ERR_BUFFER_TOO_LARGE";
      // What it took to find out counts as well.
      left -= tooLarge ? MAX_ENTRY : 0;
      // No key is that long. Slides can be called `.key` too.
      if (tooLarge && left > 0 && isKeyFile(base)) continue;
      out.push({ name, problem: e instanceof Error ? e.message : String(e) });
    }
  }
  return { manifest: decode(unpack(zip, manifest, MAX_ENTRY)), envFiles, credentialFiles };
}

/** Files and folders of an unpacked bundle that are looked at. */
const MAX_SEEN = 100_000;

/** The env files and files for credentials in a bundle that lies there unpacked, by the rules for a packed one. Links are not followed, and folders in `done` are left out. */
export function unpackedFiles(dir: string, done: Set<string>, leftOut: (file: string) => boolean): PackedFile[] {
  const out: PackedFile[] = [];
  const folders = [""];
  let left = MAX_TEXT;
  let seen = 0;
  for (let at = folders.pop(); at !== undefined; at = folders.pop()) {
    const here = path.join(dir, at, ".");
    if (done.has(here)) continue;
    done.add(here);
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(here, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? 1 : -1));
    } catch (error) {
      out.push({ name: at, problem: `${(error as NodeJS.ErrnoException).code ?? "error"}` });
    }
    const python = entries.some((e) => e.name.endsWith(".dist-info") && e.isDirectory());
    for (const e of entries) {
      const name = `${at}${e.name}`;
      if (++seen > MAX_SEEN) return [...out, { name: at, problem: "more files in the bundle than are looked through" }];
      if (e.isDirectory()) {
        if (!python && e.name !== ".git" && !PACKAGES.test(`${name}/`) && !leftOut(name)) folders.push(`${name}/`);
        continue;
      }
      if (!e.isFile() || !(isEnvFile(e.name) || isCredentialFile(e.name)) || leftOut(name)) continue;
      if (out.length >= MAX_FILES || left <= 0) return [...out, { name, problem: "more env files and keys than are read" }];
      try {
        const { size } = fs.statSync(path.join(dir, name));
        if (size > MAX_ENTRY && isKeyFile(e.name)) continue;
        if (size > MAX_ENTRY) throw new Error(`larger than ${MAX_ENTRY / 1024 / 1024} MB`);
        left -= size;
        out.push({ name, text: decode(fs.readFileSync(path.join(dir, name))) });
      } catch (error) {
        out.push({ name, problem: error instanceof Error ? (error as NodeJS.ErrnoException).code ?? error.message : String(error) });
      }
    }
  }
  return out;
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
  /** Folders that Python packages were installed to, whatever they are called. */
  const python = new Set<string>();
  for (let n = 0; n < total; n++) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) throw new Error("damaged zip archive");
    const nameLength = zip.readUInt16LE(at + 28);
    const name = zip
      .toString("utf8", at + 46, at + 46 + nameLength)
      .replace(/\\/g, "/")
      .replace(/^(?:\.?\/+)+/, "");
    const base = name.slice(name.lastIndexOf("/") + 1);
    const installed = /^(.*\/)[^/]+\.dist-info\//.exec(name)?.[1];
    if (installed !== undefined) python.add(installed);
    if (name === "manifest.json" || ((isEnvFile(base) || isCredentialFile(base)) && !PACKAGES.test(name))) {
      // Two entries with one name can show one file to a scanner and another to the client.
      const twice = found.has(name);
      if (twice && name === "manifest.json") throw new Error("the archive holds manifest.json twice");
      found.set(name, { twice, method: zip.readUInt16LE(at + 10), encrypted: (zip.readUInt16LE(at + 8) & 1) === 1, packed: zip.readUInt32LE(at + 20), local: zip.readUInt32LE(at + 42) });
    }
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  for (const name of found.keys()) {
    for (let end = name.indexOf("/"); end >= 0; end = name.indexOf("/", end + 1)) {
      if (python.has(name.slice(0, end + 1)) && name.includes("/", end + 1)) found.delete(name);
    }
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
  throw Object.assign(new Error(most < MAX_ENTRY ? "more env files and keys than are read" : `larger than ${MAX_ENTRY / 1024 / 1024} MB`), { code: "ERR_BUFFER_TOO_LARGE" });
}
