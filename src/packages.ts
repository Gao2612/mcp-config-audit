import type { Arg } from "./types.js";

/** Options that are followed by a value. */
const NPM_VALUE = /^(?:-c|--call|--registry|--cache|--prefix|-w|--workspace)$/;
const PY_VALUE = /^(?:--with|--with-editable|--with-requirements|-p|--python|--index|--index-url|--default-index|--extra-index-url|--refresh-package|--cache-dir|--directory|--project|--env-file|--pip-args)$/;
const DOCKER_FLAG = /^(?:--(?:rm|init|interactive|tty|detach|privileged|read-only|no-healthcheck|quiet|publish-all)|-[itdqP]+)$/;

/** The package or image that a start command fetches without naming one exact version of it. */
export function unpinnedPackage(launch: Arg[]): Arg | undefined {
  let words = launch;
  while (words.length > 0 && (/^(?:env|cross-env|exec|sudo|cmd(?:\.exe)?|\/c)$/i.test(words[0].value) || /^[A-Za-z_]\w*=/.test(words[0].value))) words = words.slice(1);
  const program = (words[0]?.value ?? "").replace(/^.*[\\/]/, "").replace(/\.(?:cmd|exe)$/i, "");
  const rest = words.slice(1);
  const sub = rest[0]?.value;
  let found: Arg | undefined;
  if (/^(?:npx|bunx|pnpx)$/.test(program)) found = named(rest, /^(?:-p|--package)$/, NPM_VALUE);
  else if ((program === "npm" && /^(?:exec|x)$/.test(sub)) || (/^(?:pnpm|yarn)$/.test(program) && sub === "dlx") || (program === "bun" && sub === "x")) found = named(rest.slice(1), /^(?:-p|--package)$/, NPM_VALUE);
  else if (program === "uvx") found = named(rest, /^--from$/, PY_VALUE);
  else if (program === "uv" && sub === "tool" && rest[1]?.value === "run") found = named(rest.slice(2), /^--from$/, PY_VALUE);
  else if (program === "pipx" && sub === "run") found = named(rest.slice(1), /^--spec$/, PY_VALUE);
  else if (/^(?:docker|podman|nerdctl)$/.test(program)) {
    const at = rest.findIndex((a) => a.value === "run");
    let i = at + 1;
    while (at >= 0 && i < rest.length && rest[i].value.startsWith("-")) i += DOCKER_FLAG.test(rest[i].value) || rest[i].value.includes("=") ? 1 : 2;
    const image = at >= 0 ? rest[i] : undefined;
    return image && !/\$\{|@sha256:[\da-f]{64}$|:v?\d+(?:\.\d+)+(?:[-.][\w.-]+)?$/i.test(image.value) ? image : undefined;
  }
  // What is in the bundle, and what the user picks, is not fetched under a name that is written here.
  if (!found || /^[./~]|^file:|\$\{|^[A-Za-z]:[\\/]/.test(found.value)) return undefined;
  return isExact(found.value) ? undefined : found;
}

function named(words: Arg[], spec: RegExp, takesValue: RegExp): Arg | undefined {
  for (let i = 0; i < words.length; i++) {
    const { value, loc } = words[i];
    const eq = value.indexOf("=");
    if (eq > 0 && spec.test(value.slice(0, eq))) return { value: value.slice(eq + 1), loc };
    if (spec.test(value)) return words[i + 1];
    if (takesValue.test(value)) i++;
    else if (!value.startsWith("-")) return words[i];
  }
  return undefined;
}

/** `name@1.2.3`, `name==1.2.3`, or an address with a full commit hash. */
function isExact(spec: string): boolean {
  if (spec.length > 300) return false;
  if (/^(?:git\+|https?:|github:|ssh:)|^[\w.-]+\/[\w.-]+(?:#|$)|@\s*(?:git\+|https?:)/i.test(spec)) return /[@#/][\da-f]{40}(?:$|[#./])/i.test(spec) || /\/[\w.-]*\d+\.\d+\.\d+[\w.-]*\.(?:tgz|tar\.gz|whl|zip)$/i.test(spec);
  return /^@?[^@=<>~!]+(?:@|===?)v?\d+\.\d+(?:\.\d+)*(?:[-+.]?[A-Za-z][\w.+-]*)?$/.test(spec) && !/@v?\d+\.\d+$/.test(spec);
}
