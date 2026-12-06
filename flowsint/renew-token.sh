#!/usr/bin/env bash
# Renew the Flowsint MCP access token out-of-band.
#
# Flowsint authenticates API calls with a JWT bearer token obtained from
# username/password login (POST /api/auth/token). There is no API-key auth
# and no refresh endpoint. This script performs the login interactively at
# the terminal (hidden password input) and updates FLOWSINT_TOKEN in the
# OpenCode config — credentials never pass through a model or shell history.
#
# Usage: renew-token.sh [base-url]
set -euo pipefail

CONFIG="${OPENCODE_CONFIG:-$HOME/.config/opencode/opencode.jsonc}"

BASE="${1:-${FLOWSINT_BASE_URL:-}}"
if [[ -z "$BASE" ]]; then
  BASE="$(node -e '
    const fs = require("fs");
    const m = fs.readFileSync(process.argv[1], "utf8").match(/"FLOWSINT_BASE_URL":\s*"([^"]+)"/);
    if (!m) process.exit(1);
    console.log(m[1]);
  ' "$CONFIG")" || {
    echo "Could not read FLOWSINT_BASE_URL from $CONFIG — pass the base URL as an argument." >&2
    exit 1
  }
fi

read -rp "Flowsint email: " EMAIL
read -rsp "Password: " PASS
echo

RESP="$(curl -sS --max-time 15 -X POST "$BASE/api/auth/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "username=$EMAIL" \
  --data-urlencode "password=$PASS")" || RESP=""
PASS=""

TOKEN="$(printf '%s' "$RESP" | node -e '
  let d = "";
  process.stdin.on("data", (c) => (d += c)).on("end", () => {
    try {
      const j = JSON.parse(d);
      if (!j.access_token) process.exit(1);
      console.log(j.access_token);
    } catch {
      process.exit(1);
    }
  });
')" || {
  echo "Login failed: $(printf '%s' "$RESP" | head -c 200)" >&2
  exit 1
}

# Verify the new token actually works before touching the config.
CODE="$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 "$BASE/api/auth/me" -H "Authorization: Bearer $TOKEN")"
if [[ "$CODE" != "200" ]]; then
  echo "Server rejected the new token (HTTP $CODE) — config NOT updated." >&2
  exit 1
fi

# Show the expiry (payload decode, display only).
node -e '
  const t = process.argv[1];
  try {
    const p = JSON.parse(Buffer.from(t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
    if (p.exp) console.log("Token expires: " + new Date(p.exp * 1000).toISOString());
  } catch {}
' "$TOKEN" || true

# Update FLOWSINT_TOKEN in the config, keeping a backup.
cp "$CONFIG" "$CONFIG.bak"
node -e '
  const fs = require("fs");
  const [file, token] = process.argv.slice(1);
  const s = fs.readFileSync(file, "utf8");
  const re = /("FLOWSINT_TOKEN":\s*")[^"]*(")/;
  if (!re.test(s)) {
    console.error("FLOWSINT_TOKEN key not found in " + file);
    process.exit(1);
  }
  fs.writeFileSync(file, s.replace(re, (_m, a, b) => a + token + b));
' "$CONFIG" "$TOKEN"

echo "Updated FLOWSINT_TOKEN in $CONFIG (backup: $CONFIG.bak)."
echo "Restart OpenCode (or reconnect the flowsint MCP server) to pick up the new token."