# Notes server

Made-up sample. Add it to your client:

```bash
claude mcp add notes -- npx -y @example/notes-mcp --allow-origin '*'
```

Or run it in a container:

```bash
docker run -d -p 8000:8000 -v /:/host example/notes-mcp
```
