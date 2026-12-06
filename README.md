# opencode-mcp

MCP servers used with [opencode](https://opencode.ai), one directory per server.

| Server | Description | Auth |
|--------|-------------|------|
| [`shodan/`](shodan/) | Shodan public data (no API key) | none |
| [`flowsint/`](flowsint/) | [Flowsint](https://github.com/Flowsint) CTI graphs (API client) | `FLOWSINT_TOKEN` env var |
| [`obsidian/`](obsidian/) | [obsidian-mcp-rs](https://github.com/MrRefactoring/obsidian-mcp-rs) wrapper | none |

## Setup

Each Node server needs its dependencies installed once:

```bash
cd shodan && npm install
cd ../flowsint && npm install
```

## opencode configuration

Point `~/.config/opencode/opencode.jsonc` at this directory:

```jsonc
{
  "mcp": {
    "servers": {
      "obsidian": {
        "type": "local",
        "command": ["~/.config/opencode/mcp/obsidian/run.sh"]
      },
      "shodan": {
        "type": "local",
        "command": ["node", "~/.config/opencode/mcp/shodan/index.mjs"]
      },
      "flowsint": {
        "type": "local",
        "command": ["node", "~/.config/opencode/mcp/flowsint/server.js"],
        "environment": {
          "FLOWSINT_BASE_URL": "https://your-flowsint-instance",
          "FLOWSINT_TOKEN": "<your token>"
        }
      }
    }
  }
}
```

Tokens and instance URLs stay in the local opencode config (gitignored), never in this repo.

## License

[CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) — Attribution-NonCommercial