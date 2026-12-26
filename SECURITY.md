# Security Policy

`mcp-config-audit` is a **defensive static analysis tool**. It reads manifests and configuration files. It never starts a server, never connects to one, and never runs a command it finds.

The files under `samples/` are inert test data. Their hosts are reserved names and addresses (`.invalid`, `.example`, `192.0.2.0/24`), their credentials are made up, and nothing in this repository executes them.

To report a bug or a way to slip past a rule, please open a private **GitHub Security Advisory** in this repository.
