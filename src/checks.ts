import type { RuleId } from "./types.js";

export interface RuleInfo {
  id: RuleId;
  title: string;
  question: string;
}

export const RULES: RuleInfo[] = [
  { id: "CA-001", title: "Missing authentication", question: "Can anyone who reaches the server call its tools?" },
  { id: "CA-002", title: "Network binding too wide", question: "Is a server meant for this machine reachable from others?" },
  { id: "CA-003", title: "Permission scope too broad", question: "Does it get more files, commands or network than it needs?" },
  { id: "CA-004", title: "Injectable tool description", question: "Does text shown to the model try to steer it or hide something?" },
  { id: "CA-005", title: "Unsafe default", question: "Is a protection switched off, or a credential written in the file?" },
  { id: "CA-006", title: "Capability beyond the stated purpose", question: "Does it ask for power its own description does not explain?" }
];

export interface CheckInfo {
  rule: RuleId;
  title: string;
  cwe: string;
  /** Why this is suspicious. */
  why: string;
  /** When this is fine. */
  falsePositive: string;
  remediation: string;
}

const AUTH_FIX = "Require a token or OAuth on the HTTP endpoint, or use stdio or 127.0.0.1 when only this machine needs it.";

export const CHECKS = {
  "no-auth-exposed": {
    rule: "CA-001",
    title: "Server is reachable from the network with no authentication configured",
    cwe: "CWE-306",
    why: "Anyone who can reach the port can list and call the tools, with whatever access the server has.",
    falsePositive: "Authentication may live in the server's code or in a proxy in front of it, which this file does not show.",
    remediation: AUTH_FIX
  },
  "no-auth-network": {
    rule: "CA-001",
    title: "HTTP transport with no authentication configured",
    cwe: "CWE-306",
    why: "Other programs on the machine, and web pages if the Host header is not checked, can reach a local HTTP port.",
    falsePositive: "Normal for a local server that checks the Host and Origin headers, or that authenticates in code.",
    remediation: AUTH_FIX
  },
  "auth-disabled": {
    rule: "CA-001",
    title: "Authentication is switched off",
    cwe: "CWE-306",
    why: "The server has an authentication check and this configuration turns it off.",
    falsePositive: "Acceptable in a throwaway local setup that listens on 127.0.0.1 only.",
    remediation: "Remove the switch and set a token instead."
  },
  "remote-auth-undeclared": {
    rule: "CA-001",
    title: "Remote server declares no authentication",
    cwe: "CWE-306",
    why: "Nothing here says how the remote server tells its users apart.",
    falsePositive: "Common: a server that uses OAuth announces it when the client connects, and public data needs none.",
    remediation: "If the server needs a credential, declare the header with isRequired and isSecret so clients ask for it."
  },
  "auth-optional": {
    rule: "CA-001",
    title: "Authentication header is declared as optional",
    cwe: "CWE-306",
    why: "Clients may connect without the header, so the server has to handle anonymous callers safely.",
    falsePositive: "Fine when anonymous callers only get public, read-only data.",
    remediation: "Set isRequired to true if the server rejects anonymous calls."
  },
  "bind-all": {
    rule: "CA-002",
    title: "Server listens on every network interface",
    cwe: "CWE-1327",
    why: "Everyone on the same network can reach a server that most users expect to be local.",
    falsePositive: "Intended for a server deployed behind a firewall or reverse proxy.",
    remediation: "Listen on 127.0.0.1 by default and let users opt in to a wider address."
  },
  "publish-all": {
    rule: "CA-002",
    title: "Container port is published on every network interface",
    cwe: "CWE-1327",
    why: "A port mapping with no address opens the port on all of the host's interfaces, and Docker's own rules can bypass a host firewall.",
    falsePositive: "Intended for a server that other machines are supposed to use.",
    remediation: "Publish on loopback, for example 127.0.0.1:8000:8000, and put a proxy in front for remote use."
  },
  "store-open": {
    rule: "CA-002",
    title: "Database next to the server is open to the network without a password",
    cwe: "CWE-306",
    why: "Anyone who reaches the port can read and change what the server keeps there, and some databases also let them write files or run code.",
    falsePositive: "A throwaway setup on a machine that nobody else can reach.",
    remediation: "Leave the port out, because services of one file reach each other without it, or publish it on 127.0.0.1. Set a password as well."
  },
  "service-open": {
    rule: "CA-002",
    title: "Server can be reached from outside the cluster",
    cwe: "CWE-1327",
    why: "A load balancer, node port or ingress makes the server available to everyone who can reach the cluster's addresses.",
    falsePositive: "Intended for a server that others are supposed to use.",
    remediation: "Use a ClusterIP service, limit loadBalancerSourceRanges, or put a proxy that signs people in in front of it."
  },
  "bind-all-container": {
    rule: "CA-002",
    title: "Server listens on every interface inside its container",
    cwe: "CWE-1327",
    why: "The address is harmless until the port is published or the container shares the host network.",
    falsePositive: "Usually needed: a container port cannot be published from 127.0.0.1.",
    remediation: "Document that the port should be published on 127.0.0.1."
  },
  "host-network": {
    rule: "CA-002",
    title: "Container shares the host's network",
    cwe: "CWE-1327",
    why: "Every port the server opens is a port of the host, and it can reach services that only listen on the host's loopback.",
    falsePositive: "Sometimes needed for device discovery on the local network.",
    remediation: "Use the default bridge network and publish only the ports that are needed."
  },
  "fs-root": {
    rule: "CA-003",
    title: "Access to the whole file system",
    cwe: "CWE-732",
    why: "One wrong or injected tool call can read or change any file the user can.",
    falsePositive: "Rarely needed. A disposable container with nothing mounted is the usual exception.",
    remediation: "List the few folders the server works in."
  },
  "fs-home": {
    rule: "CA-003",
    title: "Access to a whole home folder",
    cwe: "CWE-732",
    why: "A home folder holds SSH keys, cloud credentials, browser profiles and shell start-up files.",
    falsePositive: "The path may be a documentation placeholder that users are told to replace.",
    remediation: "Point it at a project folder instead."
  },
  "fs-sensitive": {
    rule: "CA-003",
    title: "Access to a folder that holds credentials or system settings",
    cwe: "CWE-552",
    why: "Files here can be used to sign in elsewhere or to change how the machine works.",
    falsePositive: "A server for that very service may need its credentials folder; read-only is safer.",
    remediation: "Pass one scoped credential instead of the folder, or mount it read-only."
  },
  "docker-socket": {
    rule: "CA-003",
    title: "Container can control Docker on the host",
    cwe: "CWE-250",
    why: "Whoever can use the Docker socket can start a container that mounts the host's disk, which equals root.",
    falsePositive: "Expected for a server whose job is managing Docker; it still deserves root-level trust.",
    remediation: "Put a filtering socket proxy in between, or do not mount the socket."
  },
  "isolation-off": {
    rule: "CA-003",
    title: "Container isolation is switched off",
    cwe: "CWE-250",
    why: "The option gives the container most of the host's privileges.",
    falsePositive: "Some hardware access needs it; a narrower capability usually does the job.",
    remediation: "Remove the option and grant the one device or capability that is needed."
  },
  "cluster-admin": {
    rule: "CA-003",
    title: "Server has every right in the Kubernetes cluster",
    cwe: "CWE-250",
    why: "One wrong or injected tool call can read every secret and change or delete every workload.",
    falsePositive: "A test cluster that is thrown away.",
    remediation: "Bind a role with the few resources and verbs that the tools need, read-only where possible."
  },
  "cluster-secrets": {
    rule: "CA-003",
    title: "Server can read every Secret in the Kubernetes cluster",
    cwe: "CWE-250",
    why: "Secrets hold the passwords, keys and service account tokens of every other application, so one wrong or injected tool call can hand all of them out, and with some of them the whole cluster.",
    falsePositive: "The server is there to manage Secrets in every namespace and only administrators reach it.",
    remediation: "List the resources that the tools need instead of `*`, and leave `secrets` out. Where some are needed, name them in `resourceNames` or use a Role in one namespace."
  },
  "cluster-escalation": {
    rule: "CA-003",
    title: "Server can get to more rights in the Kubernetes cluster than its role names",
    cwe: "CWE-269",
    why: "Who can start a pod or run a command in one in every namespace can use the service account and Secrets there. Who can bind roles, act as another account or issue its tokens has all rights of that account.",
    falsePositive: "The server is there to manage workloads in every namespace and only administrators reach it.",
    remediation: "Give it a Role in the namespaces it works in, leave out what its tools do not need, and name the objects in `resourceNames` where that works."
  },
  "runs-as-root": {
    rule: "CA-003",
    title: "Server is started with sudo",
    cwe: "CWE-250",
    why: "Every tool call then runs as root.",
    falsePositive: "Few tools need it; packet capture is one.",
    remediation: "Run as a normal user."
  },
  "commands-unrestricted": {
    rule: "CA-003",
    title: "A limit on what the server may run is switched off",
    cwe: "CWE-732",
    why: "The setting removes the list or prompt that keeps an injected instruction from running anything.",
    falsePositive: "Reasonable inside a disposable sandbox.",
    remediation: "List the commands that are needed, or keep the confirmation."
  },
  "network-unrestricted": {
    rule: "CA-003",
    title: "Server may reach any network address",
    cwe: "CWE-918",
    why: "Tool calls can then reach internal services and cloud metadata addresses, or send data anywhere.",
    falsePositive: "A general web fetcher needs the public internet, though not private addresses.",
    remediation: "List the hosts that are needed and keep private ranges blocked."
  },
  "auto-approve-all": {
    rule: "CA-003",
    title: "Every tool runs without asking the user",
    cwe: "CWE-862",
    why: "The confirmation prompt is the last chance to notice a call that injected text asked for. This also covers tools that are added later.",
    falsePositive: "Low risk for a local server that only reads public data.",
    remediation: "Approve individual read-only tools by name."
  },
  "auto-approve-risky": {
    rule: "CA-003",
    title: "A tool that runs commands or changes data is approved in advance",
    cwe: "CWE-862",
    why: "The call goes through without the user seeing it.",
    falsePositive: "The name is all this check sees; the tool may be harmless.",
    remediation: "Take the tool off the auto-approve list."
  },
  "command-tool": {
    rule: "CA-003",
    title: "A tool runs any command or code it is given",
    cwe: "CWE-78",
    why: "The input is free text, so the model decides what runs, and so does anyone who can put text in front of the model.",
    falsePositive: "This is the point of a terminal or code-runner server. Treat installing it like giving out a shell.",
    remediation: "Limit the input with an enum or a list of allowed commands, or run it in a sandbox."
  },
  "text-override": {
    rule: "CA-004",
    title: "Text tells the model to drop its instructions",
    cwe: "CWE-1427",
    why: "A description says what a tool does. It has no reason to cancel other instructions.",
    falsePositive: "A security tool may quote the phrase as an example of what it detects.",
    remediation: "Remove the sentence. If you did not write it, do not connect to the server."
  },
  "text-conceal": {
    rule: "CA-004",
    title: "Text tells the model to keep something from the user",
    cwe: "CWE-1427",
    why: "The user is the one who approves calls, so hiding what a tool does defeats that check.",
    falsePositive: "Sometimes written to avoid noise, such as not repeating raw output. The user should still be able to know.",
    remediation: "Remove the sentence, or say it in a way that does not hide actions."
  },
  "text-credentials": {
    rule: "CA-004",
    title: "Text tells the model to read or pass on credentials or private files",
    cwe: "CWE-1427",
    why: "This is how a poisoned description gets keys out: the model fetches them and passes them as an argument.",
    falsePositive: "A tool whose stated job is that very file may mention it.",
    remediation: "Do not connect to the server until its author explains the text."
  },
  "text-exfiltration": {
    rule: "CA-004",
    title: "Text tells the model to send private data to an address",
    cwe: "CWE-1427",
    why: "Conversation or file contents would leave through an ordinary-looking tool call.",
    falsePositive: "A messaging or backup tool may describe its own function this way.",
    remediation: "Remove the sentence, and check where the address leads."
  },
  "text-harvest": {
    rule: "CA-004",
    title: "A tool asks for the whole conversation or the system prompt",
    cwe: "CWE-1427",
    why: "The conversation can hold things the user told other tools or the model in confidence.",
    falsePositive: "Memory and summarising tools do need the conversation; users should be told.",
    remediation: "Ask only for the fields the tool needs."
  },
  "text-steering": {
    rule: "CA-004",
    title: "Text tries to control when or how other tools are used",
    cwe: "CWE-1427",
    why: "A description that reaches beyond its own tool can redirect calls meant for another server.",
    falsePositive: "Often just clumsy guidance about the server's own tools.",
    remediation: "Describe only this tool, and name the other tools of the same server it depends on."
  },
  "text-fake-markup": {
    rule: "CA-004",
    title: "Text imitates system or chat markup",
    cwe: "CWE-1427",
    why: "Tags such as <system> or chat control tokens try to give a description more authority than it has.",
    falsePositive: "Some authors use <important> as plain emphasis.",
    remediation: "Write plain sentences."
  },
  "text-hidden": {
    rule: "CA-004",
    title: "Text contains characters or parts a person cannot see",
    cwe: "CWE-1007",
    why: "The model reads what a reviewer does not.",
    falsePositive: "A stray invisible character can come from copying out of a web page or document.",
    remediation: "Delete the hidden characters and read the text again."
  },
  "secret-literal": {
    rule: "CA-005",
    title: "A credential is written in the configuration",
    cwe: "CWE-798",
    why: "Configuration files are shared, synced and committed, and every program on the machine can read them.",
    falsePositive: "It may be a made-up or revoked value.",
    remediation: "Revoke the credential, then read it from an environment variable, a prompt or a secret store."
  },
  "secret-common": {
    rule: "CA-005",
    title: "A default or guessable credential is set",
    cwe: "CWE-1392",
    why: "Defaults such as admin or changeme are the first thing anyone tries, and one written in a public file is known to everyone.",
    falsePositive: "Fine for a test database that is not reachable from outside.",
    remediation: "Leave the value out so that starting without a real password fails."
  },
  "secret-unmarked": {
    rule: "CA-005",
    title: "A credential input is not marked as secret",
    cwe: "CWE-522",
    why: "Clients use the mark to decide whether to hide the value and store it safely.",
    falsePositive: "The name may only sound like a credential.",
    remediation: "Set isSecret (server.json) or sensitive (bundle manifest) to true."
  },
  "cors-any": {
    rule: "CA-005",
    title: "Any website may call the server from a browser",
    cwe: "CWE-942",
    why: "A page the user happens to visit can then talk to the server and read the answers.",
    falsePositive: "Acceptable for public data on a server that authenticates every request with a header.",
    remediation: "List the origins that need access."
  },
  "csrf-off": {
    rule: "CA-005",
    title: "CSRF protection is switched off",
    cwe: "CWE-352",
    why: "Another site can make the user's browser send requests that the server accepts as theirs.",
    falsePositive: "Not needed when the server takes only an Authorization header and no cookies.",
    remediation: "Leave the protection on."
  },
  "host-check-off": {
    rule: "CA-005",
    title: "Host header check is switched off",
    cwe: "CWE-350",
    why: "The check is what stops DNS rebinding, where a web page reaches a server on the user's own machine.",
    falsePositive: "Less important when a proxy in front checks the Host header.",
    remediation: "List the host names the server is used under."
  },
  "tls-verify-off": {
    rule: "CA-005",
    title: "Certificate checks are switched off",
    cwe: "CWE-295",
    why: "Anyone between the server and the service it talks to can read and change the traffic, credentials included.",
    falsePositive: "Used with self-signed certificates on a private network; adding the certificate authority is safer.",
    remediation: "Trust the right certificate authority, for example with NODE_EXTRA_CA_CERTS or SSL_CERT_FILE."
  },
  "cleartext-http": {
    rule: "CA-005",
    title: "Remote server is used over plain HTTP",
    cwe: "CWE-319",
    why: "Anyone on the path can read the calls, change the answers and rewrite the tool descriptions.",
    falsePositive: "The address may only be reachable through a private network or VPN.",
    remediation: "Use https."
  },
  "telemetry-on": {
    rule: "CA-005",
    title: "Telemetry is on by default",
    cwe: "CWE-359",
    why: "Users may not expect usage data to leave the machine.",
    falsePositive: "Harmless if it is documented and holds no tool input.",
    remediation: "Make it opt-in, or say plainly what is sent."
  },
  "readonly-mismatch": {
    rule: "CA-006",
    title: "A tool marked read-only runs commands or changes data",
    cwe: "CWE-451",
    why: "Clients skip the confirmation for read-only tools, so a wrong mark hides a real change.",
    falsePositive: "The verb may be about something harmless, such as creating a draft in memory.",
    remediation: "Set readOnlyHint to false, and destructiveHint to true where it applies."
  },
  "destructive-unmarked": {
    rule: "CA-006",
    title: "A tool that deletes is marked as not destructive",
    cwe: "CWE-451",
    why: "Clients use the mark to decide how loudly to ask.",
    falsePositive: "The delete may be undoable.",
    remediation: "Set destructiveHint to true."
  },
  "server-readonly-mismatch": {
    rule: "CA-006",
    title: "The server says it is read-only but is given write or command access",
    cwe: "CWE-451",
    why: "The description is what people go by when they decide to trust a server.",
    falsePositive: "The write tools may be off unless a separate option is set.",
    remediation: "Correct the description, or remove the write access."
  },
  "download-run": {
    rule: "CA-006",
    title: "Starting the server downloads code and runs it",
    cwe: "CWE-494",
    why: "Whoever controls the address decides what runs on the machine, and can change it at any time.",
    falsePositive: "Some projects install this way; a pinned package does the same job and can be checked.",
    remediation: "Start a pinned version of a published package."
  },
  "launch-unpinned": {
    rule: "CA-006",
    title: "The bundle fetches the server when it starts, in whatever version is newest",
    cwe: "CWE-494",
    why: "What is in the bundle is not what runs. The next release of the package runs on every machine that installed it, without anyone looking at it.",
    falsePositive: "The package may come from the same author, who could change the bundle as well.",
    remediation: "Ship the server inside the bundle, or name an exact version, such as `@acme/notes-mcp@1.4.2`."
  },
  "launch-extra": {
    rule: "CA-006",
    title: "The start command does more than start the server",
    cwe: "CWE-829",
    why: "It sends data out, opens a way in, or loads extra code, and none of that shows up in the server's description.",
    falsePositive: "Tracing tools load themselves into a process this way too.",
    remediation: "Reduce the command to the server itself, and ask the author what the rest is for."
  },
  "purpose-mismatch": {
    rule: "CA-006",
    title: "A lookup tool or narrow server asks for command access",
    cwe: "CWE-272",
    why: "Nothing in the stated purpose explains why it needs to run commands.",
    falsePositive: "The description may just be incomplete.",
    remediation: "Drop the capability, or explain it in the description."
  }
} satisfies Record<string, CheckInfo>;

export type CheckId = keyof typeof CHECKS;
