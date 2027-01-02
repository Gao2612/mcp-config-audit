import { append } from "./append.js";
import { credentialsInText } from "./credentials.js";
import { innerCommand, splitCommand, substitutions } from "./unwrap.js";
import { applyShellDefaults, makeSetting } from "./settings.js";
import type { Arg, Loc, Mount, Publish, Setting } from "./types.js";

/** Docker's options that take a value; everything else is a bare flag. */
const VALUE_OPTIONS = new Set(
  ("-v --volume --mount -p --publish -e --env --env-file --name --network --net -u --user -w --workdir --entrypoint --pid --ipc --uts --userns --cap-add --cap-drop " +
    "--security-opt --add-host --label -l --memory -m --cpus --platform --pull --restart --device --gpus --hostname -h --tmpfs --dns --expose --log-driver --log-opt --ulimit --group-add --runtime --shm-size --stop-signal --volumes-from --ip --link --mac-address --cidfile --cgroupns --annotation --secret").split(" ")
);

export interface ContainerRun {
  settings: Setting[];
  mounts: Mount[];
  publishes: Publish[];
  isolationOff: Arg[];
  hostNetwork: Loc | undefined;
  envFiles: Arg[];
  entrypoint: Arg | undefined;
  image: string | undefined;
  /** What the container runs, after the image name. */
  rest: Arg[];
}

/** Reads `docker run ...`. `args` starts after the program name. */
export function readContainerRun(args: Arg[]): ContainerRun | undefined {
  const start = args.findIndex((a) => a.value === "run");
  if (start < 0) return undefined;
  const run: ContainerRun = {
    settings: [],
    mounts: [],
    publishes: [],
    isolationOff: [],
    hostNetwork: undefined,
    envFiles: [],
    entrypoint: undefined,
    image: undefined,
    rest: []
  };
  let i = start + 1;
  for (; i < args.length; i++) {
    const { value: raw, loc } = args[i];
    if (!raw.startsWith("-")) break;
    let name = raw;
    let value: string | undefined;
    const eq = raw.indexOf("=");
    const short = /^-([ditPq]*)([vpewulmh])(.*)$/.exec(raw);
    if (raw.startsWith("--") && eq > 0) {
      name = raw.slice(0, eq);
      value = raw.slice(eq + 1);
    } else if (short) {
      // `-itp 80:80` is `-i -t -p 80:80`, and `-p80:80` needs no space.
      if (short[1].includes("P")) readOption(run, "-P", "", loc);
      name = `-${short[2]}`;
      value = short[3] !== "" ? short[3] : args[++i]?.value;
    } else if (/^-[ditPq]+$/.test(raw)) {
      name = raw.includes("P") ? "-P" : raw;
    } else if (VALUE_OPTIONS.has(raw)) {
      value = args[++i]?.value;
    }
    readOption(run, name, value ?? "", loc);
  }
  if (i < args.length) {
    run.image = args[i].value;
    run.rest = args.slice(i + 1);
  }
  return run;
}

function readOption(run: ContainerRun, name: string, value: string, loc: Loc): void {
  switch (name) {
    case "-e":
    case "--env": {
      const eq = value.indexOf("=");
      // `-e NAME` alone passes the caller's own variable through.
      if (eq > 0) run.settings.push(makeSetting(value.slice(0, eq), value.slice(eq + 1), "env", loc));
      break;
    }
    case "--entrypoint":
      run.entrypoint = { value, loc };
      break;
    case "--env-file":
      run.envFiles.push({ value, loc });
      break;
    case "-v":
    case "--volume": {
      const m = readVolume(value, loc);
      if (m) run.mounts.push(m);
      break;
    }
    case "--mount": {
      const parts = new Map(value.split(",").map((p) => [p.split("=")[0].trim(), p.split("=").slice(1).join("=")] as const));
      const source = parts.get("source") ?? parts.get("src");
      const ro = parts.has("readonly") || parts.has("ro");
      if (source && (parts.get("type") ?? "bind") === "bind") run.mounts.push({ source, readOnly: ro, loc });
      break;
    }
    case "-p":
    case "--publish": {
      const p = readPort(value, loc);
      if (p) run.publishes.push(p);
      break;
    }
    case "-P":
    case "--publish-all":
      run.publishes.push({ address: undefined, spec: `${name} (every exposed port)`, loc });
      break;
    case "--security-opt":
      if (isUnconfined(value)) run.isolationOff.push({ value: `--security-opt ${value}`, loc });
      break;
    case "--network":
    case "--net":
      if (value === "host") run.hostNetwork = loc;
      break;
    case "--privileged":
      if (value !== "false") run.isolationOff.push({ value: "--privileged", loc });
      break;
    case "--cap-add":
      if (/^(?:ALL|(?:CAP_)?SYS_ADMIN)$/i.test(value)) run.isolationOff.push({ value: `--cap-add ${value}`, loc });
      break;
    case "--pid":
      if (value === "host") run.isolationOff.push({ value: "--pid host", loc });
      break;
  }
}

export function isUnconfined(option: string): boolean {
  return /^(?:seccomp|apparmor|systempaths)[:=]unconfined$|^label[:=]disable$/i.test(option.trim());
}

/** `source:target[:options]`, where the source may be a Windows path. Named volumes are skipped. */
export function readVolume(spec: string, loc: Loc): Mount | undefined {
  const text = applyShellDefaults(spec);
  const m = /^((?:[A-Za-z]:[\\/][^:]*)|(?:\$\{[^}]*\}[^:]*)|[^:]+):([^:]+)(?::([\w,]+))?$/.exec(text);
  if (!m) return undefined;
  const source = m[1];
  if (!/^(?:[/~.$%]|[A-Za-z]:[\\/])/.test(source)) return undefined;
  return { source, readOnly: (m[3] ?? "").split(",").includes("ro"), loc };
}

/** `[address:]host:container[/protocol]`. A container port alone gets a random host port on every interface. */
export function readPort(spec: string, loc: Loc): Publish | undefined {
  const text = applyShellDefaults(spec.trim());
  if (text === "") return undefined;
  const v6 = /^\[([^\]]*)\]:(.*)$/.exec(text);
  if (v6) return { address: v6[1], spec: text, loc };
  const parts = text.replace(/\$\{[^}]*\}/g, "0").split(":");
  return { address: parts.length >= 3 ? text.replace(/:(?:\$\{[^}]*\}|[\d-]*):(?:\$\{[^}]*\}|[\d-]+)(?:\/\w+)?$/, "") : undefined, spec: text, loc };
}

export interface DockerfileInfo {
  env: Setting[];
  /** What is written elsewhere in the file and may be a credential. */
  aside: Setting[];
  /** The start command, one entry per word. */
  command: Arg[];
  /** Lines that `$( … )` runs while it starts. */
  also: Arg[];
  user: string | undefined;
}

export function readDockerfile(text: string, locAt: (offset: number, path: string) => Loc): DockerfileInfo {
  const info: DockerfileInfo = { env: [], aside: [], command: [], also: [], user: undefined };
  let entrypoint: Arg[] = [];
  let cmd: Arg[] = [];
  const also = { entrypoint: [] as Arg[], cmd: [] as Arg[] };
  const re = /^[ \t]*([A-Za-z]+)[ \t]+((?:[^\n\\]|\\[^\n]|\\\r?\n)*)/gm;
  const src = text.replace(/^[ \t]*#[^\n]*/gm, (c) => " ".repeat(c.length));
  const named = (body: string, loc: Loc): Setting[] => {
    const words = splitCommand(body);
    if (words[0]?.includes("=")) return words.flatMap((w) => (w.indexOf("=") > 0 ? [makeSetting(w.slice(0, w.indexOf("=")), w.slice(w.indexOf("=") + 1), "env", loc)] : []));
    return words.length >= 2 ? [makeSetting(words[0], words.slice(1).join(" "), "env", loc)] : [];
  };
  for (const m of src.matchAll(re)) {
    const word = m[1].toUpperCase();
    const loc = locAt(m.index + m[0].search(/\S/), word);
    const body = m[2].replace(/\\\r?\n/g, " ").trim();
    if (word === "FROM") {
      // Only the last stage ships. What is written above it can still be read.
      append(info.aside, info.env);
      info.env = [];
      [entrypoint, also.entrypoint, cmd, also.cmd] = [[], [], [], []];
    } else if (word === "ENV") {
      append(info.env, named(body, loc));
    } else if (word === "ARG") {
      for (const w of splitCommand(body)) if (w.indexOf("=") > 0) info.aside.push(makeSetting(w.slice(0, w.indexOf("=")), w.slice(w.indexOf("=") + 1), "env", loc));
    } else if (word === "LABEL") {
      append(info.aside, named(body, loc));
    } else if (word === "CMD" || word === "ENTRYPOINT") {
      const read = commandWords(body);
      const args = read.words.map((value) => ({ value, loc }));
      const runs = read.also.map((value) => ({ value, loc }));
      if (word === "CMD") [cmd, also.cmd] = [args, runs];
      else [entrypoint, also.entrypoint, cmd, also.cmd] = [args, runs, [], []];
    } else {
      if (word === "USER") info.user = body;
      const from = m.index + m[0].length - m[2].length;
      append(info.aside, credentialsInText(word, m[2], (at) => locAt(from + at, word)));
    }
  }
  info.command = [...entrypoint, ...cmd];
  info.also = [...also.entrypoint, ...also.cmd];
  return info;
}

function commandWords(body: string): { words: string[]; also: string[] } {
  let words: string[] | undefined;
  if (body.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(body);
      if (Array.isArray(parsed)) words = parsed.map(String);
    } catch {
      // Docker falls back to the shell form too.
    }
  }
  const also = words ? [] : substitutions(body);
  words ??= splitCommand(body);
  const inner = innerCommand(words);
  return inner?.at === 0 ? { words: inner.words, also: [...also, ...inner.also] } : { words, also };
}
