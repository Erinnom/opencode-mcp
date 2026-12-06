# flowsint MCP

MCP server for [Flowsint](https://github.com/Flowsint) CTI graphs: import entities,
create relationships, and verify graph health.

Node types are validated against the instance's live type registry
(`flowsint_list_types`), so all real Flowsint types work: `Phrase`, `Location`,
`Individual`, `Username`, `Organization`, `Phone`, `Email`, `SocialAccount`,
`Message`, `ASN`, `CIDR`, `Domain`, `Website`, `Ip`, `Port`, `DNSRecord`,
`SSLCertificate`, `WebTracker`, `Credential`, `Session`, `Device`, `Malware`,
`Weapon`, `Document`, `File`, `BankAccount`, `CreditCard`, `Leak`,
`CryptoWallet`, `CryptoWalletTransaction`, `CryptoNFT`.

Unknown types would make the sketch graph return HTTP 500, so they are
rejected up front with the list of valid types. Legacy CTI aliases are
accepted: `IP`→`Ip`, `URL`→`Website`, `Text`/`Hash`/`CVE`/`TTP`/`Tool`→`Phrase`.
Entities can carry extra data in a `fields` object keyed by registry field
names; required fields are validated per type.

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
| `FLOWSINT_TOKEN` | Bearer JWT obtained from Flowsint login — **keep this out of git**. See "Token renewal" |

## Token renewal

Flowsint authenticates API calls with a JWT from username/password login
(`POST /api/auth/token`). There is no API-key auth for the API (the `/api/keys`
vault entries are third-party enricher credentials) and no refresh endpoint,
so tokens expire and must be renewed periodically.

When calls start returning 401, run the renewal script — in a terminal, or
just ask your AI agent to run it: without a TTY the script opens a desktop
terminal window automatically. Either way it prompts for credentials with
hidden input, verifies the new token, and updates `FLOWSINT_TOKEN` in your
OpenCode config (with a `.bak` backup). Credentials never pass through a
model or shell history:

```bash
~/.config/opencode/mcp/flowsint/renew-token.sh
```

OpenCode reloads the flowsint MCP server automatically when the config
changes; restart OpenCode if calls still fail.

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