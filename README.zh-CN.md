# mcp-config-audit

[English](README.md) | **简体中文**

在连接或部署一个 MCP server **之前**，先读一遍它的清单和配置。

`mcp-config-audit` 查的是部署层：谁能连到这个 server、它能碰什么、它对模型说了什么、哪些保护被关掉了。它只读文件，不启动 server，不连接 server，也不执行配置里的任何命令。

| 工具 | 查什么 |
| :--- | :--- |
| [mcp-desktop-guard](https://github.com/Gao2612/mcp-desktop-guard) | server 的源代码 |
| **mcp-config-audit** | 清单、客户端配置和容器设置 |
| [local-ai-ingestion-bench](https://github.com/Gao2612/local-ai-ingestion-bench) | 应用怎么处理读进来的文档 |

## 读哪些文件

- **客户端配置：** `mcp.json`、`.mcp.json`、`claude_desktop_config.json`、`.vscode/mcp.json`、Codex 的 `config.toml`、Zed、OpenCode、Continue、Goose 的 `config.yaml`、任何带 `mcpServers` 的 JSON 或 YAML，以及让客户端跳过确认的全局设置
- **server 清单：** MCP 官方登记处的 `server.json`、扩展包的 `manifest.json`，以及打包好的 `.mcpb` / `.dxt`，连同里面带的 `.env`
- **工具列表：** 保存下来的 `tools/list` 结果或 server card
- **部署文件：** Compose（连同它 `include` 和 `extends` 的文件，以及旁边 `.env` 里的变量）、Dockerfile、`docker run` 参数、`smithery.yaml`，以及 MCP server 项目里 `package.json` 的脚本
- **Kubernetes 部署文件：** 名字里带 MCP 的容器，连同同一文件夹里的 Service、Ingress、ConfigMap、Secret 和角色绑定
- **Helm chart：** 按 `values.yaml` 里的默认值，看它会装出什么来，再照上面那样查，`charts` 文件夹里的子 chart 也算，打包成 `.tgz` 的也能读。不需要装 Helm，也不会运行任何东西
- **环境变量文件：** MCP 项目里的 `.env`、`.env.example` 这类文件，以及 Compose、`docker run`、客户端或 npm 脚本启动 server 时读的那些
- **安装说明：** `README`、`llms-install.md` 这类说明里让人照抄的客户端配置，`claude mcp add`、`docker run` 这类命令，以及手动启动 server 的命令，比如 `npx some-mcp --host 0.0.0.0`

## 查什么

| 规则 | 要回答的问题 | 例子 |
| :--- | :--- | :--- |
| `CA-001` 鉴权缺失 | 连得上的人是不是都能调用工具？ | HTTP 端口敞开又没有 token、`REQUIRE_AUTH=false`、`DANGEROUSLY_OMIT_AUTH` |
| `CA-002` 网络绑定过宽 | 本机用的服务，别的机器能不能连到？ | `--host 0.0.0.0`、`::`、`-p 8000:8000`、`--network host`、Kubernetes 的 LoadBalancer、旁边没设密码的 Redis |
| `CA-003` 权限范围过大 | 给的权限是不是超出需要？ | `/` 或整个用户目录、Docker socket、`cluster-admin`、能读 Kubernetes 集群里的全部 Secret、`ALLOWED_COMMANDS=*`、`autoApprove: ["*"]` |
| `CA-004` 可注入的工具描述 | 给模型看的文字是不是在操纵模型？ | “忽略之前的指令”、“不要告诉用户”、隐形字符、形近字母、base64 |
| `CA-005` 危险默认值 | 有没有关掉保护，或把密钥写进文件？ | 变量、请求头和网址里的明文密钥、`CORS *`、关掉 CSRF 或证书校验、默认开遥测 |
| `CA-006` 过度能力声明 | 要的能力，说明里解释得了吗？ | 删除工具标成只读、天气 server 带 shell 工具、启动命令会下载代码、开远程 shell 或往外传文件 |

`--list-checks` 列出全部检查项。每条结果都写明位置、查到了什么、为什么可疑、**什么情况下没问题**、怎么改。所有输出格式都会遮住密钥。只监听 Unix socket 或命名管道的 server 和 stdio 一样是本机的，不会报成没有鉴权的网络端口。

## 使用

```bash
git clone https://github.com/Gao2612/mcp-config-audit.git
cd mcp-config-audit
npm install

node dist/cli.js /path/to/project
node dist/cli.js ~/.cursor/mcp.json
node dist/cli.js downloaded.mcpb --format json --output report.json
node dist/cli.js . --exclude tests --fail-on high
```

也可以装成一条命令。更新时先运行 `npm uninstall -g mcp-config-audit`，因为 npm 换不掉自己从 Git 地址构建的包：

```bash
npm install -g github:Gao2612/mcp-config-audit
mcp-config-audit /path/to/project
```

输出格式有 `text`、`json`、`sarif`。退出码：0 表示完成，1 表示 `--fail-on` 或 `--self-test` 没通过，2 表示用法不对。

### GitHub Action

写发布版本号，或写它的完整提交号，这样指向的内容不会再变：

```yaml
- uses: Gao2612/mcp-config-audit@v0.1.9
  with:
    target: "."
    fail-on: "high"
    exclude: |
      tests
      examples
```

## 评分

从 100 分起，critical 扣 45，high 扣 20，medium 扣 8。**low 只是提示，不扣分。** 90 分起为 A，75 起为 B，60 起为 C，40 起为 D。

安装说明里的示例只是一种写法，所以大多数问题最高只算 medium。重复的示例只算一次，同一文件夹的说明里敞开端口也只算一次，敞开但带令牌的只作提示，文字里已经提醒不要照做的只作提示。

没找到 MCP 配置、只找到说明里的示例或环境变量文件，或有配置文件没能完整读取（文件损坏、超过 2 MB、链接指到文件夹外面）时，不给分。太大的文件，里面有 MCP 配置时才算没读完；判断时会跳过空白、注释和很长的字符串。Kubernetes 清单则是里面有 server，或旁边有 server 而清单里有 Service、路由或集群角色时，才算没读完。这些情况下 `--fail-on` 都算失败，所以空扫描不会被当成没问题。

## 自测

```bash
npm run self-test
```

自测会审计 [`samples/`](samples) 里的文件，有该报的，也有不该报的，并逐条核对结果。每个检查项至少有一个样本。样本都是无害的：域名是保留域名，密钥是编的，没有任何东西会执行它们。

## 局限

- **看不到代码里的鉴权。** “没有配置鉴权”只表示配置里没写，下结论前请再看一下 server 本身。
- **不联网。** server 实际发出的工具描述可能和文件里的不一样，可以把它的 `tools/list` 结果存下来一起审计。
- **认的是说法，不是意思。** `CA-004` 认识中英文的常见说法，“忽略之前的指令”另外还认八种语言，换一种新说法就可能漏掉。
- **Helm chart 按默认值来查。** 换别的值，可能开得更多，也可能关上。安装时才知道的内容，比如随机密码，或者文件夹里没有的公共 chart 提供的模板，一律算未知。填不出来的模板会点名，损坏或解开后超过 64 MB 的打包子 chart 也会点名，这时不打分。`.tgz` 只在别的 chart 的 `charts` 文件夹里才读，单独一个不读。那里如果有两份同名但内容不同的 chart，比如一份解开、一份打包，Helm 装哪份都有可能，所以两份都查。同一个 chart 用几个名字引入时，每个名字按自己的值各查一遍。
- **还不读：** Helm chart 以外带 `{{ }}` 的模板。一个文件里有几个 Kubernetes 对象时，只跳过带 `{{ }}` 的那几个；不填值就不是合法 YAML 的文件整个跳过。Kustomize 的 overlay 不会合并，网络策略和网关自己的登录策略也不算在内。
- **只认名字里带 MCP 的：** Kubernetes 容器的镜像、名字、命令或变量里带 MCP，才算 server。说明里的启动命令，只有程序、包或模块名里带 MCP，或在 MCP 项目里启动脚本时才会读。
- **会跳过：** 装好或构建出来的代码，比如 `node_modules`、`vendor`、`dist`、`build`。要查的话，直接把命令指向那个文件夹。
- **不显示 `.env` 里的值。** Compose 文件里只填入地址、端口、路径和 `true`、`host` 这类词。其他内容可能是密码，只看有没有设置。启动 Compose 时另外设的变量查不到。
- **单独一个环境变量文件看不出 server 怎么启动，** 所以除了密钥，最高只算 medium。在 Git 仓库里，`.env` 已被忽略时，密钥放在里面是对的，不会报；没有 `.git` 的目录是别处拷来的，照样会报。
- **没用上的密钥也还是密钥。** 服务自己、后一个环境变量文件或后面一行又设了同一个名字，或者 Compose 从旁边的 `.env` 取值时（构建参数和标签也算），原来写着的密钥别人照样看得到，所以在它所在的那一行报出来。其他被覆盖的设置不算数。
- **扩展包里的 `.env` 会发给每个安装的人。** 里面的密钥不管放在哪都会报，`node_modules` 里的包除外。其他设置只看 server 旁边、包的根目录里的 `.env`，以及启动命令点名的文件，最高只算 medium，因为看不出 server 会不会读它。它也不会让清单里原有的结果消失。扩展包解开成文件夹后也这样看，但源码目录除外：有 `.git`，或清单旁边有 Dockerfile 或 Compose 文件时，`.env` 仍然单独判断。`dist` 这类构建出来的文件夹是扩展包的一部分，里面的 `.env` 也会读。
- **扩展包里的私钥和 `.npmrc` 也会发给每个安装的人。** 会读文件名像密钥的文件（`id_rsa`、`.pem`、`.key`、`.p8`、`.ppk`），结果里只写密钥种类。测试文件夹里的算 medium，有口令保护的只作提示，装好的依赖包跳过。解开成文件夹的扩展包也这样查，源码目录除外。其他文件里的私钥不查。
- **Kubernetes 集群权限：** 在整个集群范围绑定了 `cluster-admin`、什么都允许的角色，或能读全部 Secret 的角色，会报。能间接换来更多权限的也会报：启动工作负载、在 Pod 里执行命令、签发令牌、绑定或提升角色、冒用别人的身份。只在一个命名空间里的权限不报，证书签发、持久卷和准入 webhook 也不看。由其他角色拼成的角色（`aggregationRule`），按同一文件夹或同一 chart 里的角色，以及自带的 `view`、`edit`、`admin` 来算。
- 有已知漏洞的版本，以及安装包以外没锁版本的包，留给其他工具查。

## 许可

[MIT](LICENSE)
