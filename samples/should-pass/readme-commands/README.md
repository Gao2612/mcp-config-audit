# Notes server

Made-up sample. Add it to your client:

```bash
claude mcp add notes --env NOTES_API_KEY=your-api-key -- npx -y @example/notes-mcp
claude mcp add --transport http notes https://mcp.example.com/mcp
```

Or run it in a container, next to its database:

```bash
docker run --rm -i -e NOTES_API_KEY example/notes-mcp
docker run -d -p 5432:5432 postgres:16
```
