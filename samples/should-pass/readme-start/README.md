# Notes server

Made-up sample. Start it on this machine:

```bash
npx -y @example/notes-mcp --transport http --host 127.0.0.1 --port 8000
```

You should see:

```
INFO notes_mcp: listening on 0.0.0.0 is off
notes-mcp listens on 127.0.0.1:8000
```

Look at it with the inspector, and at the website with its own server:

```bash
npx @modelcontextprotocol/inspector --cli http://localhost:8000/mcp --transport http
npx vite --host 0.0.0.0
npx @example/notes-mcp install --client all
```
