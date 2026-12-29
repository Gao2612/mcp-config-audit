import type { Setting } from "./types.js";

/**
 * Servers whose owner publishes the login for everyone, and what that login looks like. Add one only with a source.
 * A host that merely calls itself a demo does not belong here.
 */
const PUBLIC_LOGIN: ReadonlyMap<string, (user: string, password: string) => boolean> = new Map([
  // "The username and password are the same as the dataset name", read-only: https://neo4j.com/docs/getting-started/appendix/example-data/
  ["demo.neo4jlabs.com", (user, password) => user === password && /^[a-z][a-z\d-]{1,40}$/.test(user)]
]);

/** The host of a URL or of a bare `host:port`. Anything unusual has none, and nothing is assumed about it. */
function hostOf(address: string): string | undefined {
  return /^(?:[a-z][a-z\d+.-]*:\/\/)?(?:[^\s/?#@\\]*@)?([a-z\d.-]+)(?::\d{1,5})?(?:[/?][^\s@\\]*)?$/i.exec(address.trim())?.[1].toLowerCase();
}

function isPublic(address: string, user: string, password: string): boolean {
  return PUBLIC_LOGIN.get(hostOf(address) ?? "")?.(user, password) === true;
}

/** `neo4j+s://movies:movies@demo.neo4jlabs.com` */
export function isPublicUrl(url: string): boolean {
  const m = /^[a-z][a-z\d+.-]*:\/\/([^\s/?#@\\:]+):([^\s/?#@\\:]+)@[^@]*$/i.exec(url.trim());
  return m !== null && isPublic(url, m[1], m[2]);
}

const PASSWORD = /(?:^|_)(?:password|passwd|pwd|pass)$/;
const USER = ["username", "user", "login"];
const ADDRESS = ["uri", "url", "host", "hostname", "server", "address", "endpoint", "bolt_url", "connection_uri", "connection_url"];

const known = new WeakMap<Setting[], { size: number; values: Map<string, string[]> }>();

/** Put in order once, because an env file can hold thousands of passwords. */
export function valuesByKey(settings: Setting[]): Map<string, string[]> {
  const old = known.get(settings);
  if (old?.size === settings.length) return old.values;
  const values = new Map<string, string[]>();
  for (const { key, value } of settings) {
    if (value === undefined) continue;
    const same = values.get(key);
    if (same) same.push(value);
    else values.set(key, [value]);
  }
  known.set(settings, { size: settings.length, values });
  return values;
}

/** Whether a password belongs to a login that a public server's owner gives to everyone. */
export function isPublicPassword(settings: Setting[], x: Setting): boolean {
  if (x.value === undefined || !PASSWORD.test(x.key)) return false;
  // `NEO4J_PASSWORD` goes with `NEO4J_URI` and `NEO4J_USERNAME`, and with no other address.
  const prefix = x.key.replace(PASSWORD, "");
  const values = valuesByKey(settings);
  const named = (names: string[]): string[] => names.flatMap((n) => values.get(prefix ? `${prefix}_${n}` : n) ?? []);
  const users = named(USER);
  const addresses = named(prefix ? ADDRESS : [...ADDRESS, ...ADDRESS.map((a) => `db_${a}`), ...ADDRESS.map((a) => `database_${a}`)]);
  const password = x.value;
  return users.length > 0 && addresses.length > 0 && users.every((u) => u === password) && addresses.every((a) => isPublic(a, users[0], password));
}
