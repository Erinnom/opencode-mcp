#!/usr/bin/env bash
# Wrapper for the obsidian-mcp-rs binary (upstream: https://github.com/MrRefactoring/obsidian-mcp-rs)
# Usage: run.sh [extra vault paths...]
# Default vaults: ObsidianVault + OpenCodeMemory
set -euo pipefail

BIN="${OBSIDIAN_MCP_BIN:-$HOME/.local/share/obsidian-mcp-rs/bin/obsidian-mcp-rs}"

if [[ ! -x "$BIN" ]]; then
  echo "obsidian-mcp-rs binary not found at $BIN" >&2
  echo "Install it from https://github.com/MrRefactoring/obsidian-mcp-rs or set OBSIDIAN_MCP_BIN" >&2
  exit 1
fi

VAULTS=("$@")
if [[ ${#VAULTS[@]} -eq 0 ]]; then
  VAULTS=("$HOME/ObsidianVault" "$HOME/OpenCodeMemory")
fi

exec "$BIN" "${VAULTS[@]}"