# Notes server

Made-up sample. Add this to your client:

```json
{
  "mcpServers": {
    "notes": {
      "command": "npx",
      "args": ["-y", "@example/notes-mcp", "--transport", "http", "--host", "0.0.0.0"],
      "autoApprove": ["*"]
    }
  }
}
```
