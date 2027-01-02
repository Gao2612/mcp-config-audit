import { innerCommand, pastStarter, splitChain, splitCommand } from "./unwrap.js";
import type { Arg } from "./types.js";

/** Options that are followed by a value. */
const NPM_VALUE = /^(?:-c|--call|--registry|--cache|--prefix|-w|--workspace)$/;
const PY_VALUE = /^(?:--with|--with-editable|--with-requirements|-p|--python|--index|--index-url|--default-index|--extra-index-url|--refresh-package|--cache-dir|--directory|--project|--env-file|--pip-args)$/;
const DOCKER_FLAG = /^(?:--(?:rm|init|interactive|tty|detach|privileged|read-only|no-healthcheck|quiet|publish-all)|-[itdqP]+)$/;

/** Words in front of a program that do not change which one it is. */
const IN_FRONT = /^(?:(?:.*\/)?env|cross-env|exec|sudo|nohup|time|then|do|else|!|[({]|(?:.*[\\/])?cmd(?:\.exe)?|\/[a-z])$|^[A-Za-z_]\w*=/i;

/** The package or image that a start command fetches without naming one exact version of it. */
export function unpinnedPackage(launch: Arg[], depth = 0): Arg | undefined {
  let at = 0;
  while (at < launch.length) {
    const next = pastStarter(launch, at);
    if (next > at) at = next;
    else if (IN_FRONT.test(launch[at].value)) at++;
    else break;
  }
  const words = launch.slice(at);
  const values = words.map((a) => a.value);
  // `npx -y server` in one word, as after `cmd /c`.
  const shell = innerCommand(values);
  const inner = values.length === 1 && /\s/.test(values[0]) ? splitCommand(values[0]) : shell?.at === 0 ? shell.words : undefined;
  if (inner && depth < 5) {
    const loc = words[words.length - 1].loc;
    for (const part of splitChain(inner.map((value) => ({ value, loc })))) {
      const found = unpinnedPackage(part, depth + 1);
      if (found) return found;
    }
    return undefined;
  }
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
