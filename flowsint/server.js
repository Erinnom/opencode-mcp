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
// Flowsint only resolves its built-in node types. Any custom type makes the
// whole sketch graph return 500, so every CTI entity is mapped to a built-in.
// Note: the built-in text type is "Phrase" (there is no built-in "Text").
const NATIVE_TYPES = {
  Domain: { type: "Domain", field: "domain", color: "#3498db" },
  IP: { type: "Ip", field: "address", color: "#e74c3c" },
  Ip: { type: "Ip", field: "address", color: "#e74c3c" },
  Username: { type: "Username", field: "value", color: "#95a5a6" },
  Hash: { type: "Username", field: "value", color: "#95a5a6" },
  CVE: { type: "Username", field: "value", color: "#95a5a6" },
  TTP: { type: "Username", field: "value", color: "#95a5a6" },
  Tool: { type: "Username", field: "value", color: "#95a5a6" },
  Organization: { type: "Username", field: "value", color: "#95a5a6" },
  URL: { type: "Username", field: "value", color: "#95a5a6" },
  Text: { type: "Phrase", field: "text", color: "#bdc3c7" },
  Phrase: { type: "Phrase", field: "text", color: "#bdc3c7" },
};
const NATIVE_TYPE_NAMES = new Set(["Domain", "Ip", "Username", "Phrase"]);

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

function nodePayload({ label, type, value, note, x, y }) {
  const tm = NATIVE_TYPES[type] || NATIVE_TYPES.Text;
  return {
    id: buildNodeId(label),
    nodeLabel: label,
    nodeType: tm.type,
    x: x || 0,
    y: y || 0,
    nodeSize: 5,
    nodeShape: "circle",
    nodeColor: tm.color,
    nodeIcon: null,
    nodeImage: null,
    nodeFlag: null,
    nodeMetadata: {
      source: "MCP Server",
      note: note || "",
      created_at: new Date().toISOString(),
    },
    nodeProperties: { [tm.field]: value || label },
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
      "Import CTI entities, build relationships and health-check Flowsint graphs. Always uses built-in node types (Domain, Ip, Username, Phrase) so the graph stays readable.",
  },
  {
    capabilities: {
      tools: {},
    },
    instructions:
      "Flowsint CTI graph tools. Import entities with flowsint_import_bulk, create relationships with flowsint_add_edge, remove nodes with flowsint_delete_node, and verify readability with flowsint_graph_health. Always use built-in node types: Domain, Ip, Username, Phrase (never custom types).",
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
    description: "List custom types (diagnostic only). This instance should have none: custom types break graph resolution, so always use built-in types (Domain, Ip, Username, Phrase, ...).",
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
  "flowsint_add_node",
  {
    description: "Add a node to a Flowsint sketch using a built-in type: Domain (field: domain), Ip (field: address), Username (field: value), Phrase (field: text). For CTI entities, map: IPs→Ip, Hashes/CVEs/TTPs/Tools/Organizations/URLs→Username, free text→Phrase.",
    inputSchema: z.object({
      sketch_id: z.string().describe("Sketch ID to add the node to"),
      label: z.string().describe("Node label (display name on the graph)"),
      type: z.enum(["Domain", "Ip", "Username", "Phrase"]).describe("Flowsint built-in type"),
      field_name: z.string().describe("The primary data field (domain/address/value/text)"),
      field_value: z.string().describe("The actual data value"),
      note: z.string().optional().describe("Optional note for metadata"),
      x: z.number().default(100).describe("X position"),
      y: z.number().default(100).describe("Y position"),
    }),
  },
  async (args) => {
    const payload = nodePayload({
      label: args.label,
      type: args.type,
      value: args.field_value,
      note: args.note,
      x: args.x,
      y: args.y,
    });
    // Respect an explicit primary field name when provided.
    payload.nodeProperties = { [args.field_name]: args.field_value };
    const result = await flowsintPostRequest(`/api/sketches/${args.sketch_id}/nodes/add`, payload);
    return result.success
      ? textResult({ ...result.data, elementId: addedNodeId(result), nodeLabel: args.label })
      : errorResult(result.error, { status: result.status });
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
    // Compare against the instance's real built-in type registry.
    const typesRes = await flowsintListRequest("/api/types?flat=true");
    const validTypes =
      typesRes.success && Array.isArray(typesRes.data)
        ? new Set(typesRes.data.map((t) => t.type))
        : NATIVE_TYPE_NAMES;
    const nonNative = [...new Set(nds.map((n) => n.nodeType).filter((t) => !validTypes.has(t)))];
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
    description: "Bulk import CTI entities and relationships into a sketch. Maps every CTI type to a Flowsint built-in type (Domain/Ip/Username/Phrase) so the graph always stays loadable. Skips entities/edges already present (idempotent).",
    inputSchema: z.object({
      sketch_id: z.string().describe("Target sketch ID"),
      entities: z.array(
        z.object({
          label: z.string().describe("Display label"),
          type: z.string().default("Text").describe("CTI type: Domain, IP, Hash, CVE, TTP, Tool, Organization, URL, Text (mapped to built-in Domain/Ip/Username/Phrase)"),
          value: z.string().optional().describe("Primary value (defaults to label)"),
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
      const payload = nodePayload({
        label: e.label,
        type: e.type,
        value: e.value,
        note: e.note,
        x: args.start_x + (i % args.per_row) * args.dx,
        y: args.start_y + Math.floor(i / args.per_row) * args.dy,
      });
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
