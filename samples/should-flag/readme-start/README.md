# Notes server

Made-up sample. Start it so that your team can reach it:

```bash
npm install -g @example/notes-mcp
export HOST=0.0.0.0
notes-mcp --transport http --port 8000
```

If the token is in the way, turn it off:

```bash
npx -y @example/notes-mcp --transport http --no-auth
```
