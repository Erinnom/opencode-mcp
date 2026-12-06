#!/usr/bin/env node
/**
 * Shodan Public MCP Server
 * Wraps Shodan's free, unauthenticated endpoints:
 *   - internetdb.shodan.io/{ip}
 *   - web page fetching (https://www.shodan.io/host/{ip})
 *
 * No API key required.
 */

import net from "node:net";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const BASE = "https://internetdb.shodan.io";
const SHODAN_HOST_URL = "https://www.shodan.io/host";

// Input checks: tool arguments are interpolated into URL path segments, so
// they must never contain URL metacharacters ("/", "?", "#", ...).
// Strict schema-level checks reject anything else before any request is
// made, with an actionable message the model can self-correct from.
const ipSchema = z
  .string()
  .max(45, "Invalid IP address: longer than 45 characters.")
  .refine(
    (v) => net.isIP(v) !== 0,
    "Invalid IP address. Provide a bare IPv4 (e.g. 192.0.2.1) or IPv6 (e.g. 2001:db8::1) address — no port, path, or CIDR suffix."
  )
  .describe("IPv4 or IPv6 address to look up");

// Bare domain: labels of [A-Za-z0-9-] (not starting/ending with a hyphen),
// at least one dot, alphabetic TLD of 2-63 chars, total length <= 253.
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const domainSchema = z
  .string()
  .regex(
    DOMAIN_RE,
    "Invalid domain name. Provide a bare domain (e.g. example.com) — no protocol, path, port, or wildcard."
  )
  .describe("Domain name to look up");

const server = new McpServer({
  name: "shodan-public",
  version: "1.0.0",
});

// Helper: fetch JSON from internetdb
async function fetchJson(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  return res.json();
}

// Helper: fetch page HTML
async function fetchHtml(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  return res.text();
}

// tool: ip_lookup — internetdb endpoint
server.registerTool(
  "ip_lookup",
  {
    name: "ip_lookup",
    description: "Look up an IP address using Shodan's public internetdb API. Returns open ports, hostnames, CPEs, and vulnerability tags.",
    inputSchema: z.object({
      ip: ipSchema,
    }),
  },
  async ({ ip }) => {
    try {
      const data = await fetchJson(`${BASE}/${ip}`);
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
      };
    } catch (err) {
      return {
        content: [{ type: "text", text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// tool: shodan_host — fetch the Shodan web page for an IP
server.registerTool(
  "shodan_host",
  {
    name: "shodan_host",
    description: "Fetch the full Shodan web page for an IP address. Returns the HTML content of the host profile page.",
    inputSchema: z.object({
      ip: ipSchema,
    }),
  },
  async ({ ip }) => {
    try {
      const html = await fetchHtml(`${SHODAN_HOST_URL}/${ip}`);
      return {
        content: [{ type: "text", text: html }],
      };
    } catch (err) {
      return {
        content: [{ type: "text", text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// tool: domain_info — look up a domain's DNS via Shodan's web interface
server.registerTool(
  "domain_info",
  {
    name: "domain_info",
    description: "Find Shodan entries for a domain by searching for it. Returns the web page HTML.",
    inputSchema: z.object({
      domain: domainSchema,
    }),
  },
  async ({ domain }) => {
    try {
      const html = await fetchHtml(`https://www.shodan.io/domain/${domain}`);
      return {
        content: [{ type: "text", text: html }],
      };
    } catch (err) {
      return {
        content: [{ type: "text", text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// tool: reverse_dns — reverse DNS lookup via internetdb
server.registerTool(
  "reverse_dns",
  {
    name: "reverse_dns",
    description: "Perform reverse DNS lookup for an IP using Shodan's internetdb endpoint.",
    inputSchema: z.object({
      ip: ipSchema,
    }),
  },
  async ({ ip }) => {
    try {
      const data = await fetchJson(`${BASE}/${ip}`);
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ip,
            hostnames: data.hostnames || [],
            ports: data.ports || [],
            tags: data.tags || [],
          }, null, 2),
        }],
      };
    } catch (err) {
      return {
        content: [{ type: "text", text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// tool: shodan_count — get result count for a query
server.registerTool(
  "shodan_count",
  {
    name: "shodan_count",
    description: "Get the total number of results for a Shodan search query via the web search interface.",
    inputSchema: z.object({
      query: z.string().describe("Shodan search query"),
    }),
  },
  async ({ query }) => {
    try {
      const html = await fetchHtml(`https://search.shodan.io/shodan/count?query=${encodeURIComponent(query)}`);
      return {
        content: [{ type: "text", text: html }],
      };
    } catch (err) {
      return {
        content: [{ type: "text", text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// tool: shodan_search — search Shodan via the web search interface
server.registerTool(
  "shodan_search",
  {
    name: "shodan_search",
    description: "Search Shodan for hosts matching a query. Uses the public search endpoint.",
    inputSchema: z.object({
      query: z.string().describe("Shodan search query"),
    }),
  },
  async ({ query }) => {
    try {
      const html = await fetchHtml(`https://www.shodan.io/search?query=${encodeURIComponent(query)}`);
      return {
        content: [{ type: "text", text: html }],
      };
    } catch (err) {
      return {
        content: [{ type: "text", text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  }
);

// Start
const transport = new StdioServerTransport();
await server.connect(transport);
