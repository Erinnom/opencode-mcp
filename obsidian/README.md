# obsidian MCP

Wrapper around the prebuilt [obsidian-mcp-rs](https://github.com/MrRefactoring/obsidian-mcp-rs)
binary (upstream Rust project — the binary is not vendored here).

## Install the binary

Follow the upstream install instructions; the wrapper expects the binary at
`~/.local/share/obsidian-mcp-rs/bin/obsidian-mcp-rs` (override with `OBSIDIAN_MCP_BIN`).

## Configure in opencode

```jsonc
"obsidian": {
  "type": "local",
  "command": ["~/.config/opencode/mcp/obsidian/run.sh"]
}
```

By default the wrapper opens the vaults `~/ObsidianVault` and `~/OpenCodeMemory`.
Pass additional vault paths as arguments, or set `OBSIDIAN_MCP_BIN` for a custom binary location.