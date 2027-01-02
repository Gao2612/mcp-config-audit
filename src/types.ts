export type Severity = "critical" | "high" | "medium" | "low";

export type Confidence = "high" | "medium" | "low";

/** "N/A" when nothing was audited, or when a config file could not be read. */
export type Grade = "A" | "B" | "C" | "D" | "F" | "N/A";

export type RuleId = "CA-001" | "CA-002" | "CA-003" | "CA-004" | "CA-005" | "CA-006";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

/** Higher is worse. */
export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export interface Loc {
  /** Path relative to the audited target, with forward slashes. */
  file: string;
  line: number;
  column: number;
  /** Where in the document, such as `mcpServers.files.args[2]`. */
  path: string;
}

/** One named value the server is started with, wherever it was written. */
export interface Setting {
  /** Normalised name: `--allow-origin`, `ALLOW_ORIGIN` and `allowOrigin` are all `allow_origin`. */
  key: string;
  /** The name as written. */
  name: string;
  /** Undefined for a bare flag. */
  value: string | undefined;
  origin: "arg" | "env" | "header" | "default";
  loc: Loc;
  /** From an env file that Git leaves out, which is where a credential belongs. */
  local?: boolean;
  /** Told to a server that a gateway starts and talks to over stdio, in a container or not. It says nothing about who can reach the gateway. */
  inner?: "program" | "container";
}

export interface Arg {
  value: string;
  loc: Loc;
  inner?: "program";
}

export interface Endpoint {
  value: string;
  loc: Loc;
}

export interface Mount {
  source: string;
  readOnly: boolean;
  loc: Loc;
}

/** A container port published on the host. */
export interface Publish {
  /** Host address, or undefined when none is written, which means every interface. */
  address: string | undefined;
  spec: string;
  loc: Loc;
}

export interface ToolParam {
  name: string;
  /** True when an enum, const or pattern limits what can be passed. */
  constrained: boolean;
  type: string | undefined;
  description: string;
  loc: Loc;
}

export interface ToolDecl {
  name: string;
  description: string;
  params: ToolParam[];
  readOnlyHint: boolean | undefined;
  destructiveHint: boolean | undefined;
  loc: Loc;
}

/** Text that ends up in front of the model. */
export interface ModelText {
  text: string;
  role: "tool" | "parameter" | "prompt" | "instructions" | "server";
  owner: string;
  loc: Loc;
  /** The value a parameter takes when the model gives none. */
  isDefault?: boolean;
  /** The text is a parameter's name, long enough to say something. */
  isName?: boolean;
}

export type ServerKind =
  | "client-config"
  | "registry-manifest"
  | "bundle-manifest"
  | "tools-list"
  | "compose"
  | "dockerfile"
  | "package-script"
  | "smithery"
  | "documentation"
  | "env-file"
  /** A private key or an `.npmrc` that is packed in a bundle. */
  | "credential-file"
  | "kubernetes";

/** Settings of one file that something else sets again, or that others are filled in from. */
export interface Aside {
  kind: ServerKind;
  example: ServerDecl["example"];
  settings: Setting[];
  /** Everything the file sets. */
  beside: Setting[];
  /** Another setting is filled in from them, so their values count. */
  inUse: boolean;
}

/** One MCP server as one file describes it. */
export interface ServerDecl {
  name: string;
  kind: ServerKind;
  loc: Loc;
  description: string;
  command: string | undefined;
  /** The whole start command as written, before launchers are taken off. */
  launch: Arg[];
  /** Arguments of the server itself; launcher and container options are taken out. */
  args: Arg[];
  settings: Setting[];
  headers: Setting[];
  /** Remote endpoints a client connects to. */
  endpoints: Endpoint[];
  tools: ToolDecl[];
  texts: ModelText[];
  /** Tools the client runs without asking. */
  autoApprove: Arg[];
  /** Client switches that approve more than one server. `weak` ones start servers but still ask about tools. */
  approveAll: (Arg & { weak: boolean })[];
  /** The client trusts every tool of this server. */
  trustAll: Loc | undefined;
  publishes: Publish[];
  mounts: Mount[];
  /** Where the start command asks for root. */
  elevated: Loc | undefined;
  /** Container options that remove isolation, such as `--privileged`. */
  isolationOff: Arg[];
  hostNetwork: Loc | undefined;
  /** Databases started next to it that anyone can reach without a password. */
  openStores: Arg[];
  /** The Kubernetes account it runs as may do everything in the cluster. */
  clusterAdmin: Arg | undefined;
  /** Set when a manifest lets it read every Secret in the cluster, and no more than that is known. */
  clusterSecrets: Arg | undefined;
  /** Set when a manifest lets it do something in the whole cluster that leads to more rights. */
  clusterDetour: (Arg & { short: boolean }) | undefined;
  /** The server runs in a container, so its listen address is the container's. */
  container: boolean;
  /** Settings also come from somewhere this file does not show, such as an env file that is not here. */
  unseenSettings: string | undefined;
  /** Settings that an env file only shows, commented out. */
  shown: Setting[];
  /** An env file that the start command names and that was not found. */
  missingEnvFile: string | undefined;
  /** Env files it is started with, a later one before an earlier one. */
  envFiles: (Arg & { fromCommand?: boolean })[];
  /** Settings written where it is started that do not reach it as they are. A credential in them can be read all the same. */
  aside: Aside[];
  /** Private keys in a file that comes with it. */
  privateKeys: (Arg & { locked: boolean; forTests: boolean })[];
  /** An env file inside a bundle, read together with the manifest. Only what is in the file is reported for it. */
  packed: { file: string; secretsOnly: boolean } | undefined;
  /** Counted already: the same server, read together with another chart of the same name. */
  again: boolean;
  /** Why a part of the start command was not taken apart. */
  unreadPart: string | undefined;
  /** Development or test entry. */
  dev: boolean;
  /** Shown in documentation, `warned` when the words before it say not to do it. */
  example: "plain" | "warned" | undefined;
  disabled: boolean;
  /** Names declared as secret inputs but not marked as such. */
  unmarkedSecrets: Setting[];
  /** Auth headers that the manifest says are optional. */
  optionalAuth: Setting[];
  /** The server's own card says it needs no authentication. */
  declaresNoAuth: Loc | undefined;
}

export interface Finding {
  ruleId: RuleId;
  check: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  cwe: string;
  file: string;
  line: number;
  column: number;
  /** Where in the document. */
  path: string;
  server: string;
  /** What was found, with credentials masked. */
  evidence: string;
  why: string;
  falsePositive: string;
  remediation: string;
}

export interface SkippedFile {
  file: string;
  reason: string;
}

export interface AuditResult {
  tool: "mcp-config-audit";
  version: string;
  target: string;
  summary: {
    files: number;
    servers: number;
    tools: number;
    score: number | null;
    grade: Grade;
    /** Why there is no score. */
    ungraded?: string;
    bySeverity: Record<Severity, number>;
  };
  audited: { file: string; kinds: ServerKind[]; servers: string[] }[];
  /** Files that hold MCP configuration but were not read in full. */
  unread: SkippedFile[];
  findings: Finding[];
}
