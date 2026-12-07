# opencode-mcp

MCP servers used with [opencode](https://opencode.ai), one directory per server.

| Server | Description | Auth |
|--------|-------------|------|
| [`shodan/`](shodan/) | Shodan public data (no API key) | none |
| [`flowsint/`](flowsint/) | [Flowsint](https://github.com/Flowsint) CTI graphs (API client) | `FLOWSINT_TOKEN` env var |
| [`openproject/`](openproject/) | [OpenProject](https://www.openproject.org/) work packages & projects (API v3) | `OPENPROJECT_API_KEY` env var |
| [`overleaf/`](overleaf/) | [Overleaf Community Edition](https://github.com/overleaf/overleaf) projects & files (internal web API) | `OVERLEAF_EMAIL` + `OVERLEAF_PASSWORD` env vars |
| [`obsidian/`](obsidian/) | [obsidian-mcp-rs](https://github.com/MrRefactoring/obsidian-mcp-rs) wrapper | none |

## Setup

Each Node server needs its dependencies installed once:

```bash
cd shodan && npm install
cd ../flowsint && npm install
cd ../openproject && npm install
cd ../overleaf && npm install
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
      },
      "openproject": {
        "type": "local",
        "command": ["node", "~/.config/opencode/mcp/openproject/server.js"],
        "environment": {
          "OPENPROJECT_URL": "https://your-openproject-instance",
          "OPENPROJECT_API_KEY": "<your API key>"
        }
      },
      "overleaf": {
        "type": "local",
        "command": ["node", "~/.config/opencode/mcp/overleaf/server.js"],
        "environment": {
          "OVERLEAF_URL": "https://your-overleaf-instance",
          "OVERLEAF_EMAIL": "<your email>",
          "OVERLEAF_PASSWORD": "<your password>"
        }
      }
    }
  }
}
```

Tokens and instance URLs stay in the local opencode config (gitignored), never in this repo.

## License

[Apache License 2.0](http://www.apache.org/licenses/LICENSE-2.0) — permissive with patent grant and termination clause