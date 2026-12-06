# flowsint MCP

MCP server for [Flowsint](https://github.com/Flowsint) CTI graphs: import entities,
create relationships, and verify graph health using built-in node types
(`Domain`, `Ip`, `Username`, `Phrase`).

It is an API client for a Flowsint instance — no Neo4j access needed.

## Setup

```bash
npm install
```

## Configuration

Environment variables:

| Variable | Description |
|----------|-------------|
| `FLOWSINT_BASE_URL` | Base URL of your Flowsint instance (required, e.g. `https://flowsint.example.com`) |
| `FLOWSINT_TOKEN` | API/OAuth bearer token — **keep this out of git** |

## Configure in opencode

```jsonc
"flowsint": {
  "type": "local",
  "command": ["node", "~/.config/opencode/mcp/flowsint/server.js"],
  "environment": {
    "FLOWSINT_BASE_URL": "https://your-flowsint-instance",
    "FLOWSINT_TOKEN": "<your token>"
  }
}
```