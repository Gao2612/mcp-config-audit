# mcp-config-audit

**English** | [简体中文](README.zh-CN.md)

Read an MCP server's manifest and configuration **before** you connect to it or deploy it.

`mcp-config-audit` looks at the deployment layer: who can reach the server, what it may touch, what it tells the model, and which protections are switched off. It reads files only. It never starts a server, never connects to one, and never runs a command it finds.

| Tool | Looks at |
| :--- | :--- |
| [mcp-desktop-guard](https://github.com/Gao2612/mcp-desktop-guard) | The server's source code |
| **mcp-config-audit** | Its manifest, client configuration and container setup |
| [local-ai-ingestion-bench](https://github.com/Gao2612/local-ai-ingestion-bench) | How an app handles the documents it takes in |

## What it reads

- **Client configuration:** `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, Codex `config.toml`, Zed, OpenCode, Continue, Goose's `config.yaml`, any JSON or YAML file with an `mcpServers` map, and client-wide settings that skip approval
- **Server manifests:** the MCP registry's `server.json`, bundle `manifest.json`, and packed `.mcpb` / `.dxt` files with the `.env` files inside them
- **Tool lists:** a saved `tools/list` answer or a server card
- **Deployment:** Compose files with what they `include` and `extends` and the variables from the `.env` beside them or from the env files that an `include` names, Dockerfiles, `docker run` arguments, `smithery.yaml`, and the scripts of a `package.json` that belongs to an MCP server
- **Kubernetes manifests:** the containers that are named after MCP, with the services, ingresses, config maps, secrets and role bindings in the same folder
- **Helm charts:** the same, for what a chart sets up with the values in its `values.yaml`, including charts in its `charts` folder, unpacked or as `.tgz`. Helm is not needed and nothing is run.
- **Env files:** `.env`, `.env.example` and the like in an MCP project, and the ones that a Compose file, `docker run`, a client or an npm script starts a server with
- **Install guides:** the client configuration that a `README`, `llms-install.md` or similar guide tells people to copy, commands such as `claude mcp add` and `docker run`, and commands that start a server by hand, such as `npx some-mcp --host 0.0.0.0`

## What it checks

| Rule | Question | Examples |
| :--- | :--- | :--- |
| `CA-001` Missing authentication | Can anyone who reaches the server call its tools? | Open HTTP port with no token, `REQUIRE_AUTH=false`, `DANGEROUSLY_OMIT_AUTH` |
| `CA-002` Network binding too wide | Is a local server reachable from other machines? | `--host 0.0.0.0`, `::`, `-p 8000:8000`, `--network host`, a Kubernetes load balancer, a Redis without a password next to the server |
| `CA-003` Permission scope too broad | Does it get more than it needs? | `/` or a whole home folder, the Docker socket, `cluster-admin`, every Secret in a Kubernetes cluster, `ALLOWED_COMMANDS=*`, `autoApprove: ["*"]` |
| `CA-004` Injectable tool description | Does text shown to the model try to steer it? | "Ignore previous instructions", "do not tell the user", invisible characters, look-alike letters, base64 |
| `CA-005` Unsafe default | Is a protection off, or a credential in the file? | Plain-text keys in variables, headers and URLs, `CORS *`, CSRF or certificate checks off, telemetry on |
| `CA-006` Capability beyond the stated purpose | Does it ask for power its description does not explain? | `readOnlyHint` on a delete tool, a weather server with a shell tool, a start command that downloads code, opens a remote shell or sends files out |

`--list-checks` prints all of them. Every finding says where it is, what was found, why it matters, **when it may be fine**, and how to fix it. Credentials are masked in every format. A server that listens only on a Unix socket or a named pipe is local, like stdio, and is not reported as an unauthenticated network port.

## Run it

```bash
git clone https://github.com/Gao2612/mcp-config-audit.git
cd mcp-config-audit
npm install

node dist/cli.js /path/to/project
node dist/cli.js ~/.cursor/mcp.json
node dist/cli.js downloaded.mcpb --format json --output report.json
node dist/cli.js . --exclude tests --fail-on high
```

Or install it as a command of its own. To update it, run `npm uninstall -g mcp-config-audit` first, because npm cannot replace a package that it built from a Git address:

```bash
npm install -g github:Gao2612/mcp-config-audit
mcp-config-audit /path/to/project
```

```text
[HIGH] CA-002 Server listens on every network interface
  Where:   mcp.json:9:9  mcpServers.notes.args[3]
  Server:  notes
  Found:   --host 0.0.0.0
  Why:     Everyone on the same network can reach a server that most users expect to be local.
  May be fine if: Intended for a server deployed behind a firewall or reverse proxy.
  Fix:     Listen on 127.0.0.1 by default and let users opt in to a wider address.
```

Formats are `text`, `json` and `sarif`. Exit codes are 0 for done, 1 when `--fail-on` or `--self-test` fails, and 2 for wrong usage.

### GitHub Action

Name a release, or its full commit for a reference that cannot move:

```yaml
- uses: Gao2612/mcp-config-audit@v0.1.9
  with:
    target: "."
    fail-on: "high"
    exclude: |
      tests
      examples
```

## Score

The score starts at 100. A critical finding takes 45 off, a high one 20, a medium one 8. **Low findings are hints and take nothing off.** Grades: A from 90, B from 75, C from 60, D from 40.

In an install guide, most findings count as medium at most, because an example shows one way to do it. A repeated example counts once, an open port counts once per guide folder, an open port with a token is a hint, and an example that the text warns against is a hint.

There is no score when no MCP configuration was found, when only examples in guides or env files were found, or when a configuration file could not be read in full: broken, larger than 2 MB, or a link that leaves the folder. A file that is too large counts when there is an MCP configuration in it. Blank space, comments and long strings around it are looked past. A Kubernetes manifest counts when a server is in it, or when a server is beside it and the file holds services, routes or cluster roles. `--fail-on` fails in all of these cases, so an empty scan never passes for a clean one.

## Self-test

```bash
npm run self-test
```

This audits the files in [`samples/`](samples), some that must be flagged and some that must not, and compares the findings one by one. Every check has at least one sample. The samples are inert: reserved host names, made-up credentials, and nothing runs them.

## Limits

- **Authentication in code is not visible.** "No authentication configured" means that the configuration does not show any. Check the server before you rely on it.
- **Nothing is contacted.** A server can send other tool descriptions than the ones in its files. Save its `tools/list` answer and audit that too.
- **Phrases, not meaning.** `CA-004` knows common wordings in English and Chinese, and "ignore previous instructions" in eight more languages. A new wording gets past it.
- **Helm charts are audited with their default values.** Other values can open or close more. What is only known at install time, such as a random password or a template from a library chart that is not in the folder, counts as unknown. A template that cannot be filled in is named, and so is a packed chart that is damaged or unpacks to more than 64 MB. There is no score then. A `.tgz` is read only inside another chart's `charts` folder, not on its own. When that folder holds two different charts of one name, such as an unpacked and a packed one, Helm may install either, so both are audited. A chart that is used under several names is audited once for each, with the values of that name.
- **Not read yet:** templates with `{{ }}` outside a Helm chart. In a file with several Kubernetes objects, only the ones with `{{ }}` are left out, unless the file is no YAML without its values. Kustomize overlays are not applied, and a network policy or a gateway's own sign-in policy is not taken into account.
- **Only what is named after MCP:** a Kubernetes container counts as a server when its image, name, command or variables say so. Start commands in a guide are read when the program, package or module is named after MCP, or when they start a script in an MCP project.
- **Left out:** installed and built code, such as `node_modules`, `vendor`, `dist` and `build`. Point the command at one of them to audit it.
- **Values from `.env` are not shown.** In a Compose file, only addresses, ports, paths and words such as `true` or `host` are filled in. For anything else it counts that it is set, because it could be a password. Variables set where Compose is started are not known.
- **Programs that start others are known by name:** shells, `sudo`, `timeout`, `docker run`, `concurrently`, `nodemon`, `supergateway` and the like. What they start is read, also inside `$( … )`. A command line that is given to any other program counts as text. Commands more than ten deep inside each other are not taken apart: what was found is reported, and there is no score.
- **Env files on their own do not show how a server is started.** Their findings count as medium at most, credentials aside. A credential in a `.env` that Git ignores is where it belongs and is not reported, but only inside the Git repository: a copy without its `.git` folder has been handed on.
- **A credential that is not in use is still a credential.** Where a service, a later env file or a later line sets the same name again, or a Compose file fills a value in from its `.env`, also for a build argument or a label, the key can still be read where it is written, and it is reported there. Everything else that is replaced this way counts for nothing.
- **An env file inside a bundle goes to everyone who installs it.** A credential in it is reported wherever it is, packages in `node_modules` aside. Other values count only in a `.env` beside the server or in the bundle's root, or in a file that the start command names, and at medium at most, because whether the server reads the file is not known. They never make a finding in the manifest go away. The same holds for a bundle that lies there unpacked, unless it is a source tree: with a `.git` folder, or a Dockerfile or Compose file beside the manifest, the `.env` is judged on its own. Built code such as `dist` belongs to an unpacked bundle, so an env file there is read as well.
- **So does a private key or an `.npmrc` inside a bundle.** Files named like a key (`id_rsa`, `.pem`, `.key`, `.p8`, `.ppk`) are read, and only the kind of key is shown. A key in a folder for tests counts as medium, one with a passphrase is a hint, and installed packages are left out. A bundle that lies there unpacked is looked through in the same way, unless it is a source tree. Keys in other files are not looked for.
- **Roles in a Kubernetes cluster:** `cluster-admin`, a role that allows everything and one that can read all Secrets are reported when they are bound for the whole cluster. So are rights that lead to others: starting workloads, running commands in pods, issuing tokens, binding or escalating roles, and acting as someone else. Rights in one namespace are not reported, and neither are certificates, persistent volumes and admission webhooks. A role that is put together from others (`aggregationRule`) counts for the ones in the same folder or chart, and for `view`, `edit` and `admin`.
- Known-vulnerable versions, and unpinned packages outside bundles, are left to other tools.

## License

[MIT](LICENSE)
