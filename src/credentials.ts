import { classifySecret, knownToken, urlSecret } from "./secrets.js";
import { makeSetting } from "./settings.js";
import { type Loc, type Setting } from "./types.js";
import { locAt, locOf, type TextDoc, type TNode } from "./tree.js";

export interface PrivateKey {
  /** `RSA private key`, and nothing of the key itself. */
  value: string;
  loc: Loc;
  /** Of no use without its passphrase. */
  locked: boolean;
}

/** The credentials in a line of text, such as a command, that are known by their own form or by their place in a URL. */
export function credentialsInText(name: string, text: string, loc: (at: number) => Loc): Setting[] {
  const out: Setting[] = [];
  for (const m of text.matchAll(/[^\s"'`,;|()]+/g)) {
    const known = knownToken(m[0]);
    const url = known ? undefined : /[a-z][a-z\d+.-]{0,30}:\/\/.*$/i.exec(m[0])?.[0];
    // A download can have a long random word in its path that is no secret.
    const found = known?.match ?? (url !== undefined && urlSecret(url)?.part === "user info" ? url : undefined);
    if (found !== undefined) out.push(makeSetting(name, found, "env", loc(m.index)));
  }
  return out;
}

/** The credentials anywhere in a part of a document, and the places where a variable may fill one in. */
export function credentialsBelow(doc: TextDoc, node: TNode, leaveOut: ReadonlySet<string>, name = ""): Setting[] {
  if (node.kind === "object") return node.props.flatMap((p) => (leaveOut.has(p.key) ? [] : credentialsBelow(doc, p.value, NOTHING, p.key)));
  if (node.kind === "array") return node.items.flatMap((n) => credentialsBelow(doc, n, NOTHING, name));
  if (typeof node.value !== "string") return [];
  const loc = locOf(doc, node);
  const pair = /^([\w.-]{1,200})=(.*)$/s.exec(node.value);
  const [key, value] = pair ? [pair[1], pair[2]] : [name, node.value];
  if (value.includes("$")) return [makeSetting(key, value, "env", loc)];
  if (/\s/.test(value.trim())) return credentialsInText(key, value, () => loc);
  return classifySecret(key, value) || urlSecret(value)?.part === "user info" ? [makeSetting(key, value, "env", loc)] : [];
}

const NOTHING: ReadonlySet<string> = new Set();

const MAX_KEYS = 2000;
/** An RSA key of 16384 bits takes about 13,000 characters. */
const MAX_KEY = 20_000;

/** Files that are there to hold a credential, and names that private keys often have. */
export function isCredentialFile(name: string): boolean {
  return name === ".npmrc" || isKeyFile(name);
}

export function isKeyFile(name: string): boolean {
  return /^id_(?:rsa|dsa|ecdsa|ed25519)(?:[._-][\w-]+)*$|\.(?:pem|key|p8|ppk)$/i.test(name) && !/\.pub$/i.test(name);
}

/** The private keys in a text. A certificate or a public key is none, and neither is a line that says where the key goes. */
export function privateKeys(doc: TextDoc): PrivateKey[] {
  const { text } = doc;
  const out: PrivateKey[] = [];
  const begin = /-----BEGIN ((?:[A-Z]+ ){0,2})PRIVATE KEY-----/g;
  for (let m = begin.exec(text), n = 0; m && n < MAX_KEYS; m = begin.exec(text), n++) {
    const start = m.index + m[0].length;
    const rest = text.slice(start, start + MAX_KEY);
    const end = rest.indexOf("-----END ");
    if (end < 0) continue;
    const lines = rest.slice(0, end).replace(/\\n/g, "\n").split(/\r?\n/);
    const body = lines.filter((l) => !l.includes(":")).join("").replace(/\s/g, "");
    if (body.length < 60 || !/^[A-Za-z\d+/]+={0,2}$/.test(body) || new Set(body).size < 16) continue;
    const kind = m[1].replace("ENCRYPTED ", "");
    const locked = m[1].includes("ENCRYPTED") || lines.some((l) => /^Proc-Type:.*ENCRYPTED/.test(l)) || (kind === "OPENSSH " && isLocked(body));
    out.push({ value: `${kind}private key${locked ? " with a passphrase" : ""}`, loc: locAt(doc, m.index, ""), locked });
  }
  const putty = /^PuTTY-User-Key-File-\d: ([\w-]{1,40})\r?\nEncryption: ([\w-]{1,40})\r?$/m.exec(text.slice(0, 2000));
  if (putty) out.push({ value: `PuTTY private key${putty[2] === "none" ? "" : " with a passphrase"}`, loc: locAt(doc, 0, ""), locked: putty[2] !== "none" });
  return out;
}

/** After its name, an OpenSSH key says which cipher it is locked with. */
function isLocked(body: string): boolean {
  const data = Buffer.from(body.slice(0, 200), "base64");
  const name = "openssh-key-v1\0";
  if (data.toString("latin1", 0, name.length) !== name || data.length < name.length + 8) return false;
  const length = data.readUInt32BE(name.length);
  return data.toString("latin1", name.length + 4, name.length + 4 + Math.min(length, 40)) !== "none";
}

/** `//registry.npmjs.org/:_authToken=…` */
export function npmCredentials(doc: TextDoc): Setting[] {
  const out: Setting[] = [];
  let at = 0;
  for (const line of doc.text.split("\n")) {
    const m = /^\s*(?:\/\/[^\s=]{1,1000}:)?(_authToken|_auth|_password)\s*=\s*(\S.*)$/.exec(line.slice(0, 10_000));
    if (m) out.push(makeSetting(m[1], m[2].trim().replace(/^(["'])(.*)\1$/, "$2"), "env", locAt(doc, at, m[1])));
    at += line.length + 1;
  }
  return out;
}
