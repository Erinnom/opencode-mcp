#!/usr/bin/env node
"use strict";

const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");
const { z } = require("zod");
const axios = require("axios");
const crypto = require("crypto");

const FLOWSINT_BASE_URL = process.env.FLOWSINT_BASE_URL || "";
if (!FLOWSINT_BASE_URL) {
  console.error("flowsint-mcp: FLOWSINT_BASE_URL environment variable is required");
  process.exit(1);
}

// Session management
let sessionToken = process.env.FLOWSINT_TOKEN || "";
let authToken = ""; // OAuth token

async function flowsintRequest(method, path, data = null, auth = null, isFormData = false) {
  const url = `${FLOWSINT_BASE_URL}${path}`;
  const headers = { "Content-Type": isFormData ? "application/x-www-form-urlencoded" : "application/json" };

  // Auth header
  const token = auth || authToken || sessionToken;
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const config = { method, url, headers };
  if (data && (method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE")) {
    if (isFormData) {
      const qs = Object.entries(data).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
      config.data = qs;
    } else {
      config.data = data;
    }
  }

  try {
    const response = await axios(config);
    return { success: true, data: response.data };
  } catch (error) {
    if (error.response) {
      const detail = error.response.data?.detail;
      const errorStr = typeof detail === "object" ? JSON.stringify(detail) : detail || error.message;
      return {
        success: false,
        error: errorStr,
        status: error.response.status,
      };
    }
    return { success: false, error: error.message };
  }
}

async function flowsintListRequest(path, data = null, auth = null, isFormData = false) {
  return flowsintRequest("GET", path, data, auth, isFormData);
}

async function flowsintPostRequest(path, data = null, auth = null, isFormData = false) {
  return flowsintRequest("POST", path, data, auth, isFormData);
}

// --- Graph helpers -----------------------------------------------------------
// Flowsint only resolves node types that exist in its type registry
// (/api/types?flat=true). Any unknown type makes the whole sketch graph
// return 500, so node types are validated against the live registry.
// The registry is fetched dynamically and cached, so new instance types
// (Email, Website, Malware, CryptoWallet, ...) work without code changes.

// Convenience aliases for legacy CTI names -> real registry types.
const TYPE_ALIASES = {
  ip: "Ip",
  url: "Website",
  text: "Phrase",
  hash: "Phrase",
  cve: "Phrase",
  ttp: "Phrase",
  tool: "Phrase",
};

let typeRegistry = null; // Map<typeName, {type, labelKey, icon, description, fields:[{name,required}], required:[names]}>
let registryFetchedAt = 0;
const REGISTRY_TTL_MS = 5 * 60 * 1000;

async function getTypeRegistry(force = false) {
  if (!force && typeRegistry && Date.now() - registryFetchedAt < REGISTRY_TTL_MS) {
    return typeRegistry;
  }
  const res = await flowsintListRequest("/api/types?flat=true");
  if (!res.success) {
    if (typeRegistry) return typeRegistry; // stale cache beats a hard failure
    throw new Error(`Cannot load Flowsint type registry: ${res.error}`);
  }
  const map = new Map();
  for (const t of res.data || []) {
    if (!t || !t.type || map.has(t.type)) continue; // registry can list duplicates; keep first
    map.set(t.type, {
      type: t.type,
      labelKey: t.label_key,
      icon: t.icon || null,
      description: t.description || "",
      fields: (t.fields || []).map((f) => ({ name: f.name, required: !!f.required })),
      required: (t.fields || []).filter((f) => f.required).map((f) => f.name),
    });
  }
  typeRegistry = map;
  registryFetchedAt = Date.now();
  return map;
}

// Resolve a user-supplied type name to a registry entry.
// Accepts exact names, case-insensitive names, and legacy aliases.
// Throws an Error with .validTypes when the type does not exist.
async function resolveType(name, { force = false } = {}) {
  const registry = await getTypeRegistry(force);
  const raw = String(name || "").trim();
  if (registry.has(raw)) return registry.get(raw);
  const lower = raw.toLowerCase();
  for (const [typeName, entry] of registry) {
    if (typeName.toLowerCase() === lower) return entry;
  }
  const aliasTarget = TYPE_ALIASES[lower];
  if (aliasTarget && registry.has(aliasTarget)) return registry.get(aliasTarget);
  const err = new Error(
    `Unknown node type "${raw}". Valid types: ${[...registry.keys()].sort().join(", ")}. ` +
      "Unknown types break graph loading (HTTP 500), so they are rejected."
  );
  err.validTypes = [...registry.keys()].sort();
  throw err;
}

// Build nodeProperties for a type: merge user fields, fill the primary
// (label_key) field from value/label when missing, then check required fields.
function buildNodeProperties(entry, { fields, value, label }) {
  const props = { ...(fields || {}) };
  if (entry.labelKey && props[entry.labelKey] === undefined) {
    props[entry.labelKey] = value !== undefined && value !== "" ? value : label;
  }
  const missing = entry.required.filter((f) => props[f] === undefined || props[f] === "");
  if (missing.length) {
    const err = new Error(
      `Type "${entry.type}" requires field(s): ${missing.join(", ")}. ` +
        `Provide them in "fields" (or set the primary field "${entry.labelKey}" via "value").`
    );
    err.missingFields = missing;
    throw err;
  }
  return props;
}

function buildNodeId(label) {
  return `mcp_${crypto.createHash("sha1").update(String(label)).digest("hex").substring(0, 16)}`;
}

function buildLabelIndex(graph) {
  const map = new Map();
  for (const n of (graph && graph.nds) || []) {
    if (n.nodeLabel) map.set(n.nodeLabel, n.id);
  }
  return map;
}

function nodePayload({ label, entry, fields, value, note, x, y }) {
  return {
    id: buildNodeId(label),
    nodeLabel: label,
    // Store node types lowercase, like the Flowsint web UI does.
    nodeType: String(entry.type).toLowerCase(),
    x: x || 0,
    y: y || 0,
    nodeSize: 5,
    nodeShape: "circle",
    nodeColor: null, // let Flowsint color nodes by type
    nodeIcon: null,
    nodeImage: null,
    nodeFlag: null,
    nodeMetadata: {
      source: "MCP Server",
      note: note || "",
      created_at: new Date().toISOString(),
    },
    nodeProperties: buildNodeProperties(entry, { fields, value, label }),
  };
}

function addedNodeId(result) {
  const d = result && result.data;
  return (d && d.node && d.node.id) || (d && d.id) || null;
}

function textResult(data) {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

function errorResult(message, extra) {
  return {
    content: [{ type: "text", text: JSON.stringify({ error: message, ...(extra || {}) }, null, 2) }],
    isError: true,
  };
}

// Create the MCP server
const server = new McpServer(
  {
    name: "flowsint-mcp",
    version: "1.0.0",
    title: "Flowsint CTI",
    description:
      "Import CTI entities, build relationships and health-check Flowsint graphs. Node types must exist in the Flowsint type registry (see flowsint_list_types): Phrase, Location, Individual, Username, Organization, Phone, Email, SocialAccount, Message, ASN, CIDR, Domain, Website, Ip, Port, DNSRecord, SSLCertificate, WebTracker, Credential, Session, Device, Malware, Weapon, Document, File, BankAccount, CreditCard, Leak, CryptoWallet, CryptoWalletTransaction, CryptoNFT. Unknown types make the graph return 500, so they are rejected.",
  },
  {
    capabilities: {
      tools: {},
    },
    instructions:
      "Flowsint CTI graph tools. Import entities with flowsint_import_bulk, create relationships with flowsint_add_edge, edit nodes with flowsint_update_node, remove nodes with flowsint_delete_node, and verify readability with flowsint_graph_health. Node types must be real Flowsint registry types (call flowsint_list_types for the current list with required fields); unknown types break graph loading (HTTP 500). Type matching is case-insensitive and nodes are stored with lowercase type names. Each type has a primary field (label key) and required fields — pass extra data in the fields object.",
  }
);

// Register tools
server.registerTool(
  "flowsint_register",
  {
    description: "Register a new user account on Flowsint. Requires the web UI first to set up an account, then you can use login.",
    inputSchema: z.object({
      username: z.string().describe("Desired username"),
      email: z.string().describe("Email address"),
      password: z.string().describe("Password"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/auth/register", args, null, true);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error} (status ${result.status || "unknown"})` }], isError: true };
  }
);

server.registerTool(
  "flowsint_login",
  {
    description: "Authenticate with Flowsint using username/password. Returns a session token to use for other API calls. Use your Flowsint web UI credentials.",
    inputSchema: z.object({
      username: z.string().describe("Username or email"),
      password: z.string().describe("Password"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/auth/token", args, null, true);
    if (result.success) {
      // Extract token from response - FastAPI OAuth2 typically returns { access_token: "..." }
      const resp = result.data;
      if (resp.access_token) {
        authToken = resp.access_token;
      } else {
        sessionToken = JSON.stringify(resp);
      }
      return { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] };
    }
    return { content: [{ type: "text", text: `Error: ${result.error} (status ${result.status || "unknown"})` }], isError: true };
  }
);

server.registerTool(
  "flowsint_get_current_user",
  {
    description: "Get the current authenticated user's profile information.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/auth/me");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_investigations",
  {
    description: "List all investigations in Flowsint.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/investigations");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error} (status ${result.status})` }], isError: true };
  }
);

server.registerTool(
  "flowsint_create_investigation",
  {
    description: "Create a new investigation in Flowsint.",
    inputSchema: z.object({
      name: z.string().describe("Name of the investigation"),
      description: z.string().optional().describe("Optional description"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/investigations/create", args);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_chats",
  {
    description: "List all chats in Flowsint.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/chats");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_create_chat",
  {
    description: "Create a new chat in Flowsint.",
    inputSchema: z.object({
      investigation_id: z.string().describe("Investigation ID to associate the chat with"),
      title: z.string().describe("Chat title"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/chats/create", args);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_send_chat_message",
  {
    description: "Send a message to a chat and get AI-generated response.",
    inputSchema: z.object({
      chat_id: z.string().describe("Chat ID"),
      message: z.string().describe("Message to send"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/chat", { message: args.message, chat_id: args.chat_id });
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_sketches",
  {
    description: "List all sketches (visual investigation canvases) in Flowsint.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/sketches");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_create_sketch",
  {
    description: "Create a new sketch (visual investigation canvas) in Flowsint.",
    inputSchema: z.object({
      investigation_id: z.string().describe("Investigation ID to associate the sketch with"),
      title: z.string().describe("Sketch title"),
      description: z.string().describe("Sketch description"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/sketches/create", args);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_analyses",
  {
    description: "List all analyses in Flowsint.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/analyses");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_create_analysis",
  {
    description: "Create a new analysis in Flowsint.",
    inputSchema: z.object({
      investigation_id: z.string().describe("Investigation ID to associate the analysis with"),
      title: z.string().describe("Analysis title"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/analyses/create", args);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_enrichers",
  {
    description: "List all available enrichers in Flowsint.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/enrichers");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_test_enricher",
  {
    description: "Test an enricher template with sample data.",
    inputSchema: z.object({
      enricher_name: z.string().describe("Name of the enricher to test"),
      input_data: z.string().describe("Sample input data for the enricher"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/enrichers/templates/test", {
      enricher_name: args.enricher_name,
      input_data: args.input_data,
    });
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_generate_enricher",
  {
    description: "Generate a new enricher template using AI.",
    inputSchema: z.object({
      description: z.string().describe("Description of what the enricher should do"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/enrichers/templates/generate", {
      description: args.description,
    });
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_flows",
  {
    description: "List all flows (automated investigation sequences) in Flowsint.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/flows");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_create_flow",
  {
    description: "Create a new flow (automated investigation sequence) in Flowsint.",
    inputSchema: z.object({
      investigation_id: z.string().describe("Investigation ID to associate the flow with"),
      name: z.string().describe("Flow name"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/flows/create", args);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_get_flow_raw_materials",
  {
    description: "Get raw materials for a flow.",
    inputSchema: z.object({
      flow_id: z.string().describe("Flow ID"),
    }),
  },
  async (args) => {
    const result = await flowsintListRequest(`/api/flows/raw_materials?flow_id=${args.flow_id}`);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_run_scan",
  {
    description: "Run a scan across all available scan targets.",
    inputSchema: z.object({
      target: z.string().describe("Target to scan (domain, IP, etc.)"),
      scan_type: z.string().optional().describe("Type of scan to run"),
    }),
  },
  async (args) => {
    const qs = `target=${encodeURIComponent(args.target)}${args.scan_type ? `&scan_type=${encodeURIComponent(args.scan_type)}` : ""}`;
    const result = await flowsintListRequest(`/api/scans/all?${qs}`);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_detect_type",
  {
    description: "Detect the type of a given input (domain, IP, email, etc.).",
    inputSchema: z.object({
      input: z.string().describe("Input to detect the type of"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/types/detect", { text: args.input });
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_create_api_key",
  {
    description: "Create a new API key for Flowsint.",
    inputSchema: z.object({
      name: z.string().describe("Name for the API key"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/keys/create", { name: args.name });
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_api_keys",
  {
    description: "List all API keys.",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/keys");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_chat_key_exists",
  {
    description: "Check if a chat key exists.",
    inputSchema: z.object({
      key: z.string().describe("Chat key to check"),
    }),
  },
  async (args) => {
    const result = await flowsintPostRequest("/api/keys/chat-key-exists", { key: args.key });
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_custom_types",
  {
    description: "List custom types defined on the Flowsint instance. Node types used in sketches must exist in the type registry (see flowsint_list_types); unknown types break graph resolution (HTTP 500).",
    inputSchema: z.object({}),
  },
  async () => {
    const result = await flowsintListRequest("/api/custom-types");
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_list_types",
  {
    description:
      "List the Flowsint node type registry (type, primary field, required fields, field count). Use this to pick valid node types and know which fields are required before adding nodes. Type names are case-insensitive; nodes are stored with lowercase type names (e.g. registry \"Email\" is stored as \"email\").",
    inputSchema: z.object({
      refresh: z.boolean().optional().describe("Force a refresh of the cached registry"),
    }),
  },
  async (args) => {
    try {
      const registry = await getTypeRegistry(!!args.refresh);
      const types = [...registry.values()].map((t) => ({
        type: t.type,
        primaryField: t.labelKey,
        requiredFields: t.required,
        fieldCount: t.fields.length,
        description: t.description,
      }));
      return textResult({ count: types.length, types });
    } catch (e) {
      return errorResult(e.message);
    }
  }
);

server.registerTool(
  "flowsint_add_node",
  {
    description:
      "Add a node to a Flowsint sketch. The type must be a real registry type (call flowsint_list_types); matching is case-insensitive and legacy aliases are accepted (IP→Ip, URL→Website, Text/Hash/CVE/TTP/Tool→Phrase). Nodes are stored with lowercase type names, like the web UI. Pass extra data in fields (keyed by registry field names); the primary field is filled from value or label when omitted. Required fields are validated.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to add the node to"),
      label: z.string().describe("Node label (display name on the graph)"),
      type: z.string().describe("Flowsint node type, e.g. Domain, Ip, Email, Website, Organization, Malware (see flowsint_list_types)"),
      value: z.string().optional().describe("Primary value; fills the type's primary field (defaults to label)"),
      fields: z.record(z.string()).optional().describe("Additional field values keyed by registry field name, e.g. {\"city\": \"Paris\"}"),
      field_name: z.string().optional().describe("Legacy: single field name"),
      field_value: z.string().optional().describe("Legacy: single field value"),
      note: z.string().optional().describe("Optional note for metadata"),
      x: z.number().default(100).describe("X position"),
      y: z.number().default(100).describe("Y position"),
    }),
  },
  async (args) => {
    let entry;
    try {
      entry = await resolveType(args.type);
    } catch (e) {
      return errorResult(e.message, e.validTypes ? { validTypes: e.validTypes } : undefined);
    }
    const fields = { ...(args.fields || {}) };
    if (args.field_name) fields[args.field_name] = args.field_value;
    let payload;
    try {
      payload = nodePayload({
        label: args.label,
        entry,
        fields,
        value: args.value,
        note: args.note,
        x: args.x,
        y: args.y,
      });
    } catch (e) {
      return errorResult(e.message, e.missingFields ? { missingFields: e.missingFields } : undefined);
    }
    const result = await flowsintPostRequest(`/api/sketches/${args.sketch_id}/nodes/add`, payload);
    return result.success
      ? textResult({ ...result.data, elementId: addedNodeId(result), nodeLabel: args.label, nodeType: payload.nodeType })
      : errorResult(result.error, { status: result.status });
  }
);

server.registerTool(
  "flowsint_update_node",
  {
    description:
      "Update an existing node in a sketch: change its type (stored lowercase, like the web UI), rename it, merge field values, replace its metadata note, or move it. Identify the node by node_id or by its current label. Only the provided arguments are changed — the element ID, edges and all other properties are preserved. Type changes auto-fill the new type's primary field from the label and are rolled back automatically (graph re-verified) if the resulting node would not validate. Use flowsint_list_sketch_nodes to find IDs/labels.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID"),
      node_id: z.string().optional().describe("Neo4j element ID of the node. Either node_id or label is required."),
      label: z.string().optional().describe("Current node label (display name), resolved to the element ID automatically. Either node_id or label is required."),
      new_type: z.string().optional().describe("New node type (registry type; case-insensitive, legacy aliases accepted). Stored lowercase, e.g. \"Domain\" → \"domain\"."),
      new_label: z.string().optional().describe("New display label (rename the node)"),
      fields: z.record(z.string()).optional().describe("Field values to merge into the node's properties, keyed by registry field name, e.g. {\"city\": \"Paris\"}"),
      note: z.string().optional().describe("Replacement for the metadata note"),
      x: z.number().optional().describe("New X position"),
      y: z.number().optional().describe("New Y position"),
    }),
  },
  async (args) => {
    if (!args.node_id && !args.label) {
      return errorResult("Provide node_id or label.");
    }
    const hasChange =
      args.new_type !== undefined ||
      args.new_label !== undefined ||
      (args.fields && Object.keys(args.fields).length > 0) ||
      args.note !== undefined ||
      args.x !== undefined ||
      args.y !== undefined;
    if (!hasChange) {
      return errorResult("Nothing to update: provide new_type, new_label, fields, note, x and/or y.");
    }

    // Fetch the graph to resolve the target node and read its current properties.
    const graph = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    if (!graph.success) {
      return errorResult(graph.error, { status: graph.status, hint: "Graph not loadable." });
    }
    const nds = (graph.data && graph.data.nds) || [];
    let target = args.node_id ? nds.find((n) => n.id === args.node_id) : null;
    if (!target && args.label) {
      const index = buildLabelIndex(graph.data);
      const id = index.get(args.label);
      if (id) target = nds.find((n) => n.id === id) || null;
    }
    if (!target) {
      const needle = String(args.label || args.node_id || "").toLowerCase();
      return errorResult("Node not found in sketch", {
        nodeId: args.node_id || null,
        label: args.label || null,
        suggestions: nds
          .map((n) => n.nodeLabel)
          .filter((l) => String(l).toLowerCase().includes(needle))
          .slice(0, 5),
      });
    }

    // Resolve the new type against the live registry (case-insensitive + aliases).
    let entry = null;
    if (args.new_type !== undefined) {
      try {
        entry = await resolveType(args.new_type);
      } catch (e) {
        return errorResult(e.message, e.validTypes ? { validTypes: e.validTypes } : undefined);
      }
    }

    // Snapshot the old state so we can roll back if a change breaks the graph.
    const oldState = {
      nodeType: target.nodeType,
      nodeLabel: target.nodeLabel,
      x: target.x,
      y: target.y,
      note: (target.nodeMetadata || {}).note,
      props: target.nodeProperties || {},
    };

    const updates = {};
    if (entry) updates.nodeType = String(entry.type).toLowerCase();
    if (args.new_label !== undefined) updates.nodeLabel = args.new_label;
    if (args.x !== undefined) updates.x = args.x;
    if (args.y !== undefined) updates.y = args.y;
    if (args.note !== undefined) updates.nodeMetadata = { note: args.note };

    // Merge field updates. When changing type, make sure the new type's
    // primary field exists (filled from the new/current label) and its
    // required fields are satisfied — same guarantees as flowsint_add_node.
    const fieldUpdates = { ...(args.fields || {}) };
    if (entry) {
      const current = target.nodeProperties || {};
      if (
        entry.labelKey &&
        current[entry.labelKey] === undefined &&
        fieldUpdates[entry.labelKey] === undefined
      ) {
        fieldUpdates[entry.labelKey] = args.new_label !== undefined ? args.new_label : target.nodeLabel;
      }
      const merged = { ...current, ...fieldUpdates };
      const missing = entry.required.filter((f) => merged[f] === undefined || merged[f] === "");
      if (missing.length) {
        return errorResult(
          `Type "${entry.type}" requires field(s): ${missing.join(", ")}. ` +
            `The node does not have them — provide them in "fields".`,
          { missingFields: missing }
        );
      }
    }
    if (Object.keys(fieldUpdates).length) updates.nodeProperties = fieldUpdates;

    const result = await flowsintRequest("PUT", `/api/sketches/${args.sketch_id}/nodes/edit`, {
      nodeId: target.id,
      updates,
    });
    if (!result.success) {
      return errorResult(result.error, { status: result.status });
    }

    // Type/field changes can make the node unloadable (the backend validates
    // field values against the type's Pydantic model — e.g. Ip.address must
    // be a valid IP — and a failing node makes the WHOLE graph return 500).
    // Verify the graph still loads; if not, roll the node back. nodes/edit
    // matches by element ID, so it works even on a broken graph.
    const check = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    if (!check.success) {
      const rollback = {};
      if (updates.nodeType !== undefined) rollback.nodeType = oldState.nodeType;
      if (updates.nodeLabel !== undefined) rollback.nodeLabel = oldState.nodeLabel ?? null;
      if (updates.x !== undefined) rollback.x = oldState.x ?? null;
      if (updates.y !== undefined) rollback.y = oldState.y ?? null;
      if (updates.nodeMetadata !== undefined) rollback.nodeMetadata = { note: oldState.note ?? null };
      if (updates.nodeProperties) {
        const restore = {};
        for (const k of Object.keys(updates.nodeProperties)) {
          restore[k] = oldState.props[k] !== undefined ? oldState.props[k] : null; // null removes the property
        }
        rollback.nodeProperties = restore;
      }
      const rb = await flowsintRequest("PUT", `/api/sketches/${args.sketch_id}/nodes/edit`, {
        nodeId: target.id,
        updates: rollback,
      });
      return errorResult(
        "Update applied but broke graph loading — changes rolled back" +
          (rb.success ? "" : " (ROLLBACK FAILED, manual fix needed: " + rb.error + ")"),
        {
          status: check.status,
          rolledBack: rb.success,
          hint:
            'The new type likely rejects the derived/provided field value (e.g. Ip.address must be a valid IP, ' +
            'Email.address a valid email). Provide valid values in "fields".',
        }
      );
    }

    return textResult({
      updated: true,
      elementId: target.id,
      nodeLabel: updates.nodeLabel !== undefined ? updates.nodeLabel : target.nodeLabel,
      nodeType: updates.nodeType !== undefined ? updates.nodeType : target.nodeType,
      changes: updates,
    });
  }
);

server.registerTool(
  "flowsint_delete_node",
  {
    description: "Delete a node from a sketch by label or Neo4j element ID. The node's relationships are deleted automatically. Use flowsint_list_sketch_nodes or flowsint_get_graph to find the element ID. Provide either node_id or label.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID"),
      node_id: z.string().optional().describe("Neo4j element ID of the node (from the graph). Either node_id or label is required."),
      label: z.string().optional().describe("Node label (display name). Resolved to the element ID automatically. Either node_id or label is required."),
    }),
  },
  async (args) => {
    if (!args.node_id && !args.label) {
      return errorResult("Provide node_id or label.");
    }
    let targetId = args.node_id;
    if (!targetId) {
      const graph = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
      if (!graph.success) {
        return errorResult(graph.error, { status: graph.status, hint: "Graph not loadable." });
      }
      const index = buildLabelIndex(graph.data);
      targetId = index.get(args.label);
      if (!targetId) {
        const all = [...index.keys()];
        return errorResult("Node label not found", {
          label: args.label,
          suggestions: all.filter((l) => l.toLowerCase().includes(String(args.label).toLowerCase())).slice(0, 5),
        });
      }
    }
    const result = await flowsintRequest("DELETE", `/api/sketches/${args.sketch_id}/nodes`, {
      nodeIds: [targetId],
    });
    return result.success
      ? textResult({ deleted: true, nodeId: targetId, label: args.label || null, result: result.data })
      : errorResult(result.error, { status: result.status, nodeId: targetId });
  }
);

server.registerTool(
  "flowsint_get_graph",
  {
    description: "Get the graph (nodes and edges) for a sketch. Returns {nds: [...], rls: [...]} where nds are nodes and rls are relationships.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to query"),
    }),
  },
  async (args) => {
    const result = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    return result.success
      ? { content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }] }
      : { content: [{ type: "text", text: `Error: ${result.error}` }], isError: true };
  }
);

server.registerTool(
  "flowsint_graph_health",
  {
    description: "Health-check a sketch graph using the exact endpoint the web UI calls. Reports HTTP status, node/edge counts and any non-native node types (custom types make the graph return 500).",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to check"),
    }),
  },
  async (args) => {
    const result = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    if (!result.success) {
      return textResult({
        healthy: false,
        sketchId: args.sketch_id,
        status: result.status || null,
        error: result.error,
        hint: "A 500 here usually means the sketch contains non-native node types. Re-import it with flowsint_import_bulk.",
      });
    }
    const nds = result.data.nds || [];
    const rls = result.data.rls || [];
    // Compare against the instance's real type registry (case-insensitive:
    // nodes created from the web UI may store lowercase type names).
    let validLower;
    try {
      validLower = new Set([...(await getTypeRegistry()).keys()].map((t) => t.toLowerCase()));
    } catch {
      validLower = new Set();
    }
    const nonNative = validLower.size
      ? [...new Set(nds.map((n) => n.nodeType).filter((t) => !validLower.has(String(t).toLowerCase())))]
      : [];
    return textResult({
      healthy: nonNative.length === 0,
      sketchId: args.sketch_id,
      status: 200,
      nodes: nds.length,
      edges: rls.length,
      nodeTypes: [...new Set(nds.map((n) => n.nodeType))],
      nonNativeTypes: nonNative,
    });
  }
);

server.registerTool(
  "flowsint_list_sketch_nodes",
  {
    description: "List nodes of a sketch (id, label, type) using the graph endpoint. Fails with a clear message if the graph is broken.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to inspect"),
    }),
  },
  async (args) => {
    const result = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    if (!result.success) {
      return errorResult(result.error, {
        status: result.status,
        hint: "Graph not loadable — likely non-native node types.",
      });
    }
    const nodes = (result.data.nds || []).map((n) => ({ id: n.id, label: n.nodeLabel, type: n.nodeType }));
    return textResult({ count: nodes.length, nodes });
  }
);

server.registerTool(
  "flowsint_add_edge",
  {
    description: "Create a relationship between two nodes identified by their labels. Resolves labels to the real Neo4j element IDs automatically (the API requires element IDs, not labels).",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID"),
      source_label: z.string().describe("Label of the source node"),
      target_label: z.string().describe("Label of the target node"),
      label: z.string().default("related-to").describe("Relationship label"),
      type: z.enum(["one-way", "two-way"]).default("one-way").describe("Relationship direction type"),
    }),
  },
  async (args) => {
    const graph = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    if (!graph.success) {
      return errorResult(graph.error, { status: graph.status, hint: "Graph not loadable." });
    }
    const index = buildLabelIndex(graph.data);
    const missing = [args.source_label, args.target_label].filter((l) => !index.has(l));
    if (missing.length) {
      const all = [...index.keys()];
      const suggestions = {};
      for (const m of missing) {
        suggestions[m] = all.filter((l) => l.toLowerCase().includes(m.toLowerCase())).slice(0, 5);
      }
      return errorResult("Node label(s) not found", { missing, suggestions });
    }
    const result = await flowsintPostRequest(`/api/sketches/${args.sketch_id}/relations/add`, {
      source: index.get(args.source_label),
      target: index.get(args.target_label),
      type: args.type,
      label: args.label,
    });
    return result.success ? textResult(result.data) : errorResult(result.error, { status: result.status });
  }
);

server.registerTool(
  "flowsint_import_bulk",
  {
    description:
      "Bulk import CTI entities and relationships into a sketch. Entity types must be real Flowsint registry types (call flowsint_list_types); legacy aliases accepted (IP→Ip, URL→Website, Text/Hash/CVE/TTP/Tool→Phrase). Required fields are validated per type, so no entity can break the graph. Skips entities/edges already present (idempotent).",
    inputSchema: z.object({
      sketch_id: z.string().describe("Target sketch ID"),
      entities: z.array(
        z.object({
          label: z.string().describe("Display label"),
          type: z.string().default("Phrase").describe("Flowsint node type (see flowsint_list_types), e.g. Domain, Ip, Email, Website, Organization"),
          value: z.string().optional().describe("Primary value; fills the type's primary field (defaults to label)"),
          fields: z.record(z.string()).optional().describe("Additional field values keyed by registry field name, e.g. {\"url\": \"https://x.example\", \"title\": \"X\"}"),
          note: z.string().optional().describe("Optional note"),
        })
      ),
      edges: z
        .array(
          z.object({
            source: z.string().describe("Source node label"),
            target: z.string().describe("Target node label"),
            label: z.string().default("related-to"),
            type: z.enum(["one-way", "two-way"]).default("one-way"),
          })
        )
        .optional(),
      start_x: z.number().default(-500),
      start_y: z.number().default(0),
      dx: z.number().default(120),
      dy: z.number().default(100),
      per_row: z.number().default(10),
    }),
  },
  async (args) => {
    const graph = await flowsintListRequest(`/api/sketches/${args.sketch_id}/graph`);
    if (!graph.success) {
      return errorResult("Target sketch graph is not loadable; import into a fresh sketch instead.", {
        status: graph.status,
        error: graph.error,
      });
    }
    const index = buildLabelIndex(graph.data);
    const existingEdges = new Set((graph.data.rls || []).map((e) => `${e.source}|${e.target}|${e.label}`));

    let addedNodes = 0;
    let skippedNodes = 0;
    const failedNodes = [];
    for (let i = 0; i < args.entities.length; i++) {
      const e = args.entities[i];
      if (index.has(e.label)) {
        skippedNodes++;
        continue;
      }
      let payload;
      try {
        const entry = await resolveType(e.type);
        payload = nodePayload({
          label: e.label,
          entry,
          fields: e.fields,
          value: e.value,
          note: e.note,
          x: args.start_x + (i % args.per_row) * args.dx,
          y: args.start_y + Math.floor(i / args.per_row) * args.dy,
        });
      } catch (err) {
        failedNodes.push({ label: e.label, error: err.message });
        continue;
      }
      const r = await flowsintPostRequest(`/api/sketches/${args.sketch_id}/nodes/add`, payload);
      const id = addedNodeId(r);
      if (r.success && id) {
        index.set(e.label, id);
        addedNodes++;
      } else {
        failedNodes.push({ label: e.label, error: r.error });
      }
    }

    let addedEdges = 0;
    let skippedEdges = 0;
    const failedEdges = [];
    for (const edge of args.edges || []) {
      const s = index.get(edge.source);
      const t = index.get(edge.target);
      if (!s || !t) {
        failedEdges.push({ ...edge, error: "missing node label" });
        continue;
      }
      const key = `${s}|${t}|${edge.label}`;
      if (existingEdges.has(key)) {
        skippedEdges++;
        continue;
      }
      const r = await flowsintPostRequest(`/api/sketches/${args.sketch_id}/relations/add`, {
        source: s,
        target: t,
        type: edge.type,
        label: edge.label,
      });
      if (r.success) {
        addedEdges++;
        existingEdges.add(key);
      } else {
        failedEdges.push({ ...edge, error: r.error });
      }
    }

    return textResult({
      sketchId: args.sketch_id,
      addedNodes,
      skippedNodes,
      failedNodes,
      addedEdges,
      skippedEdges,
      failedEdges,
      totalNodes: index.size,
    });
  }
);

server.registerTool(
  "flowsint_delete_sketch",
  {
    description: "Delete a sketch by ID. Use to remove broken/test sketches that return 500.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to delete"),
    }),
  },
  async (args) => {
    const result = await flowsintRequest("DELETE", `/api/sketches/${args.sketch_id}`);
    return result.success
      ? textResult({ deleted: true, sketchId: args.sketch_id })
      : errorResult(result.error, { status: result.status });
  }
);

server.registerTool(
  "flowsint_update_sketch",
  {
    description: "Update a sketch's title and/or description.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to update"),
      title: z.string().optional().describe("New title"),
      description: z.string().optional().describe("New description"),
    }),
  },
  async (args) => {
    const body = {};
    if (args.title !== undefined) body.title = args.title;
    if (args.description !== undefined) body.description = args.description;
    if (!Object.keys(body).length) {
      return errorResult("Nothing to update: provide title and/or description.");
    }
    const result = await flowsintRequest("PUT", `/api/sketches/${args.sketch_id}`, body);
    return result.success ? textResult(result.data) : errorResult(result.error, { status: result.status });
  }
);

// Start the server
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Flowsint MCP server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
