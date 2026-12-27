# Notes server

Made-up sample. Add this to your client:

```json
{
  "mcpServers": {
    "notes": {
      "command": "npx",
      "args": ["-y", "@example/notes-mcp", "/path/to/notes"],
      "env": { "NOTES_API_KEY": "your-api-key" }
    }
  }
}
```
