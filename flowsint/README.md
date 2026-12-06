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