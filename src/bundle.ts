import zlib from "node:zlib";

const MAX_MANIFEST = 2 * 1024 * 1024;

/**
 * Takes manifest.json out of an .mcpb file, which is a zip archive. Nothing is
 * written to disk, and no other entry is unpacked.
 */
export function readBundleManifest(zip: Buffer): string {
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
  let found: string | undefined;
  for (let n = 0; n < total; n++) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) throw new Error("damaged zip archive");
    const method = zip.readUInt16LE(at + 10);
    const packed = zip.readUInt32LE(at + 20);
    const nameLength = zip.readUInt16LE(at + 28);
    const local = zip.readUInt32LE(at + 42);
    const name = zip.toString("utf8", at + 46, at + 46 + nameLength);
    if (name === "manifest.json") {
      // Two entries with one name can show one manifest to a scanner and another to the client.
      if (found !== undefined) throw new Error("the archive holds manifest.json twice");
      if (local + 30 > zip.length || zip.readUInt32LE(local) !== 0x04034b50) throw new Error("damaged zip archive");
      const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
      const data = zip.subarray(start, start + packed);
      if (method !== 0 && method !== 8) throw new Error(`manifest.json uses compression method ${method}`);
      found = (method === 0 ? data : zlib.inflateRawSync(data, { maxOutputLength: MAX_MANIFEST })).toString("utf8");
    }
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  if (found === undefined) throw new Error("no manifest.json in the archive");
  return found;
}
