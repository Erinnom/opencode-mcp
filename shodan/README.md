# shodan public MCP

MCP server for [Shodan](https://www.shodan.io) public data — **no API key required**.
It queries the public Shodan API/internetDB endpoints and scrapes public host/domain pages.

## Tools

- `shodan_host` — fetch the public Shodan web page for an IP address
- (see `index.mjs` for the full tool list)

## Setup

```bash
npm install
```

## Configure in opencode

```jsonc
"shodan": {
  "type": "local",
  "command": ["node", "~/.config/opencode/mcp/shodan/index.mjs"]
}
```