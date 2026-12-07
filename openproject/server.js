#!/usr/bin/env node
"use strict";

const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");
const { z } = require("zod");
const axios = require("axios");

// --- Configuration ------------------------------------------------------------
// Credentials come from the environment only, never from tool arguments.
// OPENPROJECT_API_KEY (My account → Access tokens → API) is preferred: it does
// not expire. OPENPROJECT_BEARER_TOKEN (OAuth2) is the fallback but expires
// after ~2 hours.
const OPENPROJECT_URL = (process.env.OPENPROJECT_URL || "").replace(/\/+$/, "");
if (!OPENPROJECT_URL) {
  console.error("openproject-mcp: OPENPROJECT_URL environment variable is required");
  process.exit(1);
}

const API_KEY = process.env.OPENPROJECT_API_KEY || "";
const BEARER_TOKEN = process.env.OPENPROJECT_BEARER_TOKEN || "";
if (!API_KEY && !BEARER_TOKEN) {
  console.error(
    "openproject-mcp: warning: neither OPENPROJECT_API_KEY nor OPENPROJECT_BEARER_TOKEN is set — all calls will fail with 401. " +
      "Create an API key under My account → Access tokens → API in OpenProject."
  );
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function authHeaders() {
  if (API_KEY) {
    return { Authorization: "Basic " + Buffer.from(`apikey:${API_KEY}`).toString("base64") };
  }
  if (BEARER_TOKEN) {
    return { Authorization: `Bearer ${BEARER_TOKEN}` };
  }
  return {};
}

// --- API client ---------------------------------------------------------------

// Extract a human-readable message from an OpenProject error payload.
function extractErrorMessage(data) {
  if (!data || typeof data !== "object") return null;
  const ve = data._embedded && data._embedded.validationErrors;
  if (Array.isArray(ve) && ve.length) {
    return ve
      .map((v) => v.message || v.description || v.error || JSON.stringify(v))
      .join("; ");
  }
  if (Array.isArray(data.errors) && data.errors.length) return data.errors.join("; ");
  return data.message || data.error_description || null;
}

async function opRequest(method, path, { body, params } = {}) {
  try {
    const response = await axios({
      method,
      url: `${OPENPROJECT_URL}${path}`,
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      data: body,
      params,
      timeout: 30000,
    });
    return { success: true, data: response.data };
  } catch (error) {
    if (error.response) {
      let message = extractErrorMessage(error.response.data) || error.message;
      if (error.response.status === 401 && !API_KEY && !BEARER_TOKEN) {
        message += " — no credentials configured: set OPENPROJECT_API_KEY (My account → Access tokens → API).";
      }
      return { success: false, error: message, status: error.response.status };
    }
    return { success: false, error: error.message };
  }
}

// Fetch a full HAL collection, paginating internally up to `limit` elements.
async function fetchCollection(path, { params = {}, limit = 100 } = {}) {
  const elements = [];
  let offset = 0;
  let total = null;
  while (elements.length < limit) {
    const pageSize = Math.min(100, limit - elements.length);
    const res = await opRequest("GET", path, { params: { ...params, pageSize, offset } });
    if (!res.success) return res;
    const batch = (res.data && res.data._embedded && res.data._embedded.elements) || [];
    elements.push(...batch);
    if (typeof res.data.total === "number") total = res.data.total;
    if (!batch.length) break;
    offset += batch.length;
    if (total !== null && offset >= total) break;
  }
  return { success: true, data: { elements: elements.slice(0, limit), total } };
}

// --- Reference data caches ------------------------------------------------------
// Statuses, types, priorities and users are small and change rarely; cache them
// (like the Flowsint type registry) so name resolution needs one API call per
// 5 minutes instead of per tool invocation.

const CACHE_TTL_MS = 5 * 60 * 1000;
const caches = {}; // name -> {data, fetchedAt}

async function cachedCollection(name, path, { limit = 1000 } = {}) {
  const hit = caches[name];
  if (hit && Date.now() - hit.fetchedAt < CACHE_TTL_MS) return hit.data;
  const res = await fetchCollection(path, { limit });
  if (!res.success) {
    if (hit) return hit.data; // stale cache beats a hard failure
    throw new Error(`Cannot load OpenProject ${name}: ${res.error}`);
  }
  caches[name] = { data: res.data.elements || [], fetchedAt: Date.now() };
  return caches[name].data;
}

function findById(ref, items) {
  const id = String(ref);
  return items.find((i) => String(i.id) === id) || null;
}

function matchByName(ref, items, nameOf) {
  const needle = String(ref).trim().toLowerCase();
  const matches = items.filter((i) => nameOf(i).toLowerCase() === needle);
  if (matches.length === 1) return { ok: true, item: matches[0] };
  if (matches.length > 1) {
    return { ok: false, error: `Ambiguous "${ref}": ${matches.map((m) => `#${m.id} ${nameOf(m)}`).join(", ")}. Use the id instead.` };
  }
  const near = items
    .filter((i) => nameOf(i).toLowerCase().includes(needle))
    .slice(0, 5)
    .map((i) => `#${i.id} ${nameOf(i)}`);
  return { ok: false, error: `No match for "${ref}".` + (near.length ? ` Close matches: ${near.join(", ")}.` : "") };
}

// Resolve a "name or id" reference against a cached collection.
// Returns {ok, id, name} or {ok:false, error}.
async function resolveRef(collection, path, ref, nameOf) {
  let items;
  try {
    items = await cachedCollection(collection, path);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (/^\d+$/.test(String(ref))) {
    const item = findById(ref, items);
    if (!item) return { ok: false, error: `${collection} id ${ref} not found. Use openproject_list_${collection} to see valid values.` };
    return { ok: true, id: item.id, name: nameOf(item) };
  }
  const m = matchByName(ref, items, nameOf);
  if (!m.ok) return { ok: false, error: m.error };
  return { ok: true, id: m.item.id, name: nameOf(m.item) };
}

const statusName = (s) => s.name;
const typeName = (t) => t.name;
const priorityName = (p) => p.name;
const userName = (u) => [u.firstName, u.lastName].filter(Boolean).join(" ") || u.login || u.name || `#${u.id}`;

async function resolveStatus(ref) { return resolveRef("statuses", "/api/v3/statuses", ref, statusName); }
async function resolveType(ref) { return resolveRef("types", "/api/v3/types", ref, typeName); }
async function resolvePriority(ref) { return resolveRef("priorities", "/api/v3/priorities", ref, priorityName); }

async function resolveUser(ref) {
  let items;
  try {
    items = await cachedCollection("users", "/api/v3/users", { limit: 1000 });
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (/^\d+$/.test(String(ref))) {
    const item = findById(ref, items);
    if (!item) return { ok: false, error: `User id ${ref} not found. Use openproject_list_users to see valid users.` };
    return { ok: true, id: item.id, name: userName(item) };
  }
  const needle = String(ref).trim().toLowerCase();
  const matches = items.filter((u) => {
    const candidates = [u.login, u.name, userName(u), [u.firstName, u.lastName].filter(Boolean).join(" ")].filter(Boolean);
    return candidates.some((c) => c.toLowerCase() === needle);
  });
  if (matches.length === 1) return { ok: true, id: matches[0].id, name: userName(matches[0]) };
  if (matches.length > 1) {
    return { ok: false, error: `Ambiguous user "${ref}": ${matches.map((u) => `#${u.id} ${userName(u)}`).join(", ")}. Use the user id instead.` };
  }
  const near = items
    .filter((u) => userName(u).toLowerCase().includes(needle))
    .slice(0, 5)
    .map((u) => `#${u.id} ${userName(u)}`);
  return { ok: false, error: `No user matching "${ref}".` + (near.length ? ` Close matches: ${near.join(", ")}.` : " Use openproject_list_users.") };
}

// --- Summarizers ----------------------------------------------------------------

function linkTitle(wp, name) {
  const l = wp && wp._links && wp._links[name];
  return (l && l.title) || null;
}

function summarizeWorkPackage(wp) {
  return {
    id: wp.id,
    subject: wp.subject,
    status: linkTitle(wp, "status"),
    type: linkTitle(wp, "type"),
    project: linkTitle(wp, "project"),
    assignee: linkTitle(wp, "assignee"),
    responsible: linkTitle(wp, "responsible"),
    priority: linkTitle(wp, "priority"),
    startDate: wp.startDate || null,
    dueDate: wp.dueDate || null,
    doneRatio: wp.doneRatio != null ? wp.doneRatio : null,
    createdAt: wp.createdAt || null,
    updatedAt: wp.updatedAt || null,
    lockVersion: wp.lockVersion != null ? wp.lockVersion : null,
  };
}

function summarizeProject(p) {
  return {
    id: p.id,
    identifier: p.identifier,
    name: p.name,
    active: p.active !== false,
    startDate: p.startDate || null,
    endDate: p.endDate || null,
    createdAt: p.createdAt || null,
  };
}

function summarizeUser(u) {
  return { id: u.id, name: userName(u), login: u.login || null, mail: u.mail || null, admin: !!u.admin };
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

// --- Server ---------------------------------------------------------------------

const server = new McpServer(
  {
    name: "openproject-mcp",
    version: "1.0.0",
    title: "OpenProject",
    description:
      "Query and manage an OpenProject instance (API v3): work packages (search, create, update, comment), projects, and reference data (statuses, types, priorities, users).",
  },
  {
    capabilities: { tools: {} },
    instructions:
      "OpenProject tools. Typical flows: (1) find work packages with openproject_list_work_packages (project scope, query text/ID search, status, assignee, priority, type, updated-since filters); (2) inspect one with openproject_get_work_package (includes description and lockVersion); (3) create with openproject_create_work_package — project, type, status, assignee and priority accept names or numeric ids; (4) modify with openproject_update_work_package — lockVersion is refetched automatically when omitted. Use openproject_list_types / openproject_list_statuses / openproject_list_priorities / openproject_list_users to discover valid values. Dates are YYYY-MM-DD.",
  }
);

// --- Tools: users & projects ----------------------------------------------------

server.registerTool(
  "openproject_get_current_user",
  {
    description: "Get the authenticated OpenProject user (id, name, login, mail, admin flag).",
    inputSchema: z.object({}),
  },
  async () => {
    const res = await opRequest("GET", "/api/v3/users/me");
    return res.success ? textResult(summarizeUser(res.data)) : errorResult(res.error, { status: res.status });
  }
);

server.registerTool(
  "openproject_list_projects",
  {
    description: "List OpenProject projects the user can see (id, identifier, name, active, dates).",
    inputSchema: z.object({
      limit: z.number().int().min(1).max(200).default(100).describe("Maximum number of projects to return"),
    }),
  },
  async ({ limit }) => {
    const res = await fetchCollection("/api/v3/projects", { limit });
    if (!res.success) return errorResult(res.error, { status: res.status });
    const projects = res.data.elements.map(summarizeProject);
    return textResult({ count: projects.length, total: res.data.total, projects });
  }
);

server.registerTool(
  "openproject_get_project",
  {
    description: "Get one project by numeric id or identifier (the slug used in URLs).",
    inputSchema: z.object({
      project: z.string().describe("Project id or identifier"),
    }),
  },
  async ({ project }) => {
    const res = await opRequest("GET", `/api/v3/projects/${encodeURIComponent(project)}`);
    if (!res.success) return errorResult(res.error, { status: res.status });
    const p = res.data;
    return textResult({
      ...summarizeProject(p),
      description: (p.description && p.description.raw) || null,
      status: linkTitle(p, "status"),
    });
  }
);

server.registerTool(
  "openproject_list_users",
  {
    description: "List OpenProject users (id, name, login, mail). Use to find user ids for assignee fields.",
    inputSchema: z.object({
      limit: z.number().int().min(1).max(500).default(100).describe("Maximum number of users to return"),
    }),
  },
  async ({ limit }) => {
    const res = await fetchCollection("/api/v3/users", { limit });
    if (!res.success) return errorResult(res.error, { status: res.status });
    const users = res.data.elements.map(summarizeUser);
    return textResult({ count: users.length, total: res.data.total, users });
  }
);

// --- Tools: reference data -------------------------------------------------------

server.registerTool(
  "openproject_list_statuses",
  {
    description: "List work package statuses (id, name, closed?). Status names can be passed to create/update/list tools.",
    inputSchema: z.object({}),
  },
  async () => {
    try {
      const items = await cachedCollection("statuses", "/api/v3/statuses");
      return textResult({
        statuses: items.map((s) => ({ id: s.id, name: s.name, isClosed: !!s.isClosed, isDefault: !!s.isDefault })),
      });
    } catch (e) {
      return errorResult(e.message);
    }
  }
);

server.registerTool(
  "openproject_list_types",
  {
    description: "List work package types (id, name), e.g. Task, Bug, Feature. Type names can be passed to create/update/list tools.",
    inputSchema: z.object({}),
  },
  async () => {
    try {
      const items = await cachedCollection("types", "/api/v3/types");
      return textResult({
        types: items.map((t) => ({ id: t.id, name: t.name, isDefault: !!t.isDefault })),
      });
    } catch (e) {
      return errorResult(e.message);
    }
  }
);

server.registerTool(
  "openproject_list_priorities",
  {
    description: "List work package priorities (id, name), e.g. Low, Normal, High, Immediate. Priority names can be passed to create/update/list tools.",
    inputSchema: z.object({}),
  },
  async () => {
    try {
      const items = await cachedCollection("priorities", "/api/v3/priorities");
      return textResult({
        priorities: items.map((p) => ({ id: p.id, name: p.name })),
      });
    } catch (e) {
      return errorResult(e.message);
    }
  }
);

// --- Tools: work packages ---------------------------------------------------------

server.registerTool(
  "openproject_list_work_packages",
  {
    description:
      "Query work packages. Filters combine with AND. Provide `project` (id or identifier) to scope to one project, or leave empty to search all visible work packages. `query` searches subject or work package ID. `status`, `priority`, `type`, `assigned_to` accept names or numeric ids (use the openproject_list_* tools to discover them). `state` filters open/closed independently of a specific status. `updated_since` (YYYY-MM-DD) returns work packages updated on or after that date. Results are summarized (id, subject, status, type, project, assignee, priority, dates, lockVersion); use openproject_get_work_package for the full record including description.",
    inputSchema: z.object({
      project: z.string().optional().describe("Project id or identifier to scope the query"),
      query: z.string().optional().describe("Free text or work package ID to search in subject/ID"),
      status: z.string().optional().describe("Status name or id (exact work package status)"),
      state: z.enum(["open", "closed"]).optional().describe("Filter by open or closed status (any status of that kind)"),
      assigned_to: z.string().optional().describe("Assignee user id or name"),
      priority: z.string().optional().describe("Priority name or id"),
      type: z.string().optional().describe("Work package type name or id"),
      updated_since: z.string().regex(DATE_RE).optional().describe("Only work packages updated on or after this date (YYYY-MM-DD)"),
      sort: z
        .enum(["updated_desc", "updated_asc", "created_desc", "due_asc", "id_asc"])
        .default("updated_desc")
        .describe("Sort order"),
      limit: z.number().int().min(1).max(100).default(50).describe("Page size (max 100)"),
      offset: z.number().int().min(0).default(0).describe("Result offset for pagination"),
    }),
  },
  async (args) => {
    const filters = [];
    try {
      if (args.status) {
        const r = await resolveStatus(args.status);
        if (!r.ok) return errorResult(r.error);
        filters.push({ status: { operator: "=", values: [String(r.id)] } });
      }
      if (args.state === "open") filters.push({ status: { operator: "o", values: [] } });
      if (args.state === "closed") filters.push({ status: { operator: "c", values: [] } });
      if (args.assigned_to) {
        const r = await resolveUser(args.assigned_to);
        if (!r.ok) return errorResult(r.error);
        filters.push({ assignedTo: { operator: "=", values: [String(r.id)] } });
      }
      if (args.priority) {
        const r = await resolvePriority(args.priority);
        if (!r.ok) return errorResult(r.error);
        filters.push({ priority: { operator: "=", values: [String(r.id)] } });
      }
      if (args.type) {
        const r = await resolveType(args.type);
        if (!r.ok) return errorResult(r.error);
        filters.push({ type: { operator: "=", values: [String(r.id)] } });
      }
      if (args.query) filters.push({ subjectOrId: { operator: "**", values: [args.query] } });
      if (args.updated_since) filters.push({ updatedAt: { operator: ">d", values: [args.updated_since] } });
    } catch (e) {
      return errorResult(e.message);
    }

    const SORTS = {
      updated_desc: [["updatedAt", "desc"]],
      updated_asc: [["updatedAt", "asc"]],
      created_desc: [["createdAt", "desc"]],
      due_asc: [["dueDate", "asc"]],
      id_asc: [["id", "asc"]],
    };
    const path = args.project
      ? `/api/v3/projects/${encodeURIComponent(args.project)}/work_packages`
      : "/api/v3/work_packages";
    const params = {
      pageSize: args.limit,
      offset: args.offset,
      sortBy: JSON.stringify(SORTS[args.sort]),
    };
    if (filters.length) params.filters = JSON.stringify(filters);

    const res = await opRequest("GET", path, { params });
    if (!res.success) return errorResult(res.error, { status: res.status });
    const elements = (res.data._embedded && res.data._embedded.elements) || [];
    return textResult({
      total: res.data.total != null ? res.data.total : null,
      count: elements.length,
      offset: args.offset,
      work_packages: elements.map(summarizeWorkPackage),
    });
  }
);

server.registerTool(
  "openproject_get_work_package",
  {
    description:
      "Get one work package by id: full summary plus description (raw text), author and lockVersion (needed for optimistic-locking updates).",
    inputSchema: z.object({
      work_package_id: z.string().describe("Work package id (numeric)"),
    }),
  },
  async ({ work_package_id }) => {
    const res = await opRequest("GET", `/api/v3/work_packages/${encodeURIComponent(work_package_id)}`);
    if (!res.success) return errorResult(res.error, { status: res.status });
    const wp = res.data;
    return textResult({
      ...summarizeWorkPackage(wp),
      description: (wp.description && wp.description.raw) || null,
      author: linkTitle(wp, "author"),
    });
  }
);

server.registerTool(
  "openproject_create_work_package",
  {
    description:
      "Create a work package in a project. `project` is required (id or identifier). `type`, `status`, `assignee` and `priority` accept names or numeric ids and are resolved automatically; omit `type` only if the project has a single default type. `description` is stored as markdown by default (or textile via description_format). Dates are YYYY-MM-DD. Returns the created work package including its lockVersion.",
    inputSchema: z.object({
      project: z.string().describe("Target project id or identifier"),
      subject: z.string().min(1).max(255).describe("Work package subject/title"),
      description: z.string().optional().describe("Description text"),
      description_format: z.enum(["markdown", "textile"]).default("markdown").describe("Description format"),
      type: z.string().optional().describe("Work package type name or id"),
      status: z.string().optional().describe("Initial status name or id"),
      assignee: z.string().optional().describe("Assignee user id or name"),
      priority: z.string().optional().describe("Priority name or id"),
      start_date: z.string().regex(DATE_RE).optional().describe("Start date (YYYY-MM-DD)"),
      due_date: z.string().regex(DATE_RE).optional().describe("Due date (YYYY-MM-DD)"),
      done_ratio: z.number().int().min(0).max(100).optional().describe("Progress percent"),
    }),
  },
  async (args) => {
    const links = { project: { href: `/api/v3/projects/${encodeURIComponent(args.project)}` } };
    try {
      if (args.type) {
        const r = await resolveType(args.type);
        if (!r.ok) return errorResult(r.error);
        links.type = { href: `/api/v3/types/${r.id}` };
      }
      if (args.status) {
        const r = await resolveStatus(args.status);
        if (!r.ok) return errorResult(r.error);
        links.status = { href: `/api/v3/statuses/${r.id}` };
      }
      if (args.assignee) {
        const r = await resolveUser(args.assignee);
        if (!r.ok) return errorResult(r.error);
        links.assignee = { href: `/api/v3/users/${r.id}` };
      }
      if (args.priority) {
        const r = await resolvePriority(args.priority);
        if (!r.ok) return errorResult(r.error);
        links.priority = { href: `/api/v3/priorities/${r.id}` };
      }
    } catch (e) {
      return errorResult(e.message);
    }

    const body = { subject: args.subject, _links: links };
    if (args.description) body.description = { format: args.description_format, raw: args.description };
    if (args.start_date) body.startDate = args.start_date;
    if (args.due_date) body.dueDate = args.due_date;
    if (args.done_ratio !== undefined) body.doneRatio = args.done_ratio;

    const res = await opRequest("POST", "/api/v3/work_packages", { body });
    if (!res.success) return errorResult(res.error, { status: res.status });
    return textResult({ created: true, work_package: summarizeWorkPackage(res.data) });
  }
);

server.registerTool(
  "openproject_update_work_package",
  {
    description:
      "Update a work package (PATCH — only provided fields change). `lock_version` is optional: when omitted it is fetched automatically, but a concurrent edit between fetch and update can still cause a conflict (just retry). Status/assignee/priority/type accept names or ids. Dates are YYYY-MM-DD. Returns the updated work package with its new lockVersion.",
    inputSchema: z.object({
      work_package_id: z.string().describe("Work package id to update"),
      lock_version: z.number().int().optional().describe("Current lockVersion (fetched automatically when omitted)"),
      subject: z.string().min(1).max(255).optional().describe("New subject"),
      description: z.string().optional().describe("New description text"),
      description_format: z.enum(["markdown", "textile"]).default("markdown").describe("Description format"),
      status: z.string().optional().describe("New status name or id"),
      assignee: z.string().optional().describe("New assignee user id or name"),
      priority: z.string().optional().describe("New priority name or id"),
      type: z.string().optional().describe("New work package type name or id"),
      start_date: z.string().regex(DATE_RE).optional().describe("Start date (YYYY-MM-DD)"),
      due_date: z.string().regex(DATE_RE).optional().describe("Due date (YYYY-MM-DD)"),
      done_ratio: z.number().int().min(0).max(100).optional().describe("Progress percent"),
    }),
  },
  async (args) => {
    const hasChange =
      args.subject !== undefined ||
      args.description !== undefined ||
      args.status !== undefined ||
      args.assignee !== undefined ||
      args.priority !== undefined ||
      args.type !== undefined ||
      args.start_date !== undefined ||
      args.due_date !== undefined ||
      args.done_ratio !== undefined;
    if (!hasChange) {
      return errorResult("Nothing to update: provide at least one field to change.");
    }

    // Optimistic locking: fetch the current lockVersion when not provided.
    let lockVersion = args.lock_version;
    if (lockVersion === undefined) {
      const current = await opRequest("GET", `/api/v3/work_packages/${encodeURIComponent(args.work_package_id)}`);
      if (!current.success) {
        return errorResult(current.error, { status: current.status, hint: "Cannot read the work package to get its lockVersion." });
      }
      lockVersion = current.data.lockVersion;
    }

    const body = { lockVersion };
    const links = {};
    try {
      if (args.status) {
        const r = await resolveStatus(args.status);
        if (!r.ok) return errorResult(r.error);
        links.status = { href: `/api/v3/statuses/${r.id}` };
      }
      if (args.assignee) {
        const r = await resolveUser(args.assignee);
        if (!r.ok) return errorResult(r.error);
        links.assignee = { href: `/api/v3/users/${r.id}` };
      }
      if (args.priority) {
        const r = await resolvePriority(args.priority);
        if (!r.ok) return errorResult(r.error);
        links.priority = { href: `/api/v3/priorities/${r.id}` };
      }
      if (args.type) {
        const r = await resolveType(args.type);
        if (!r.ok) return errorResult(r.error);
        links.type = { href: `/api/v3/types/${r.id}` };
      }
    } catch (e) {
      return errorResult(e.message);
    }
    if (Object.keys(links).length) body._links = links;
    if (args.subject !== undefined) body.subject = args.subject;
    if (args.description !== undefined) body.description = { format: args.description_format, raw: args.description };
    if (args.start_date !== undefined) body.startDate = args.start_date;
    if (args.due_date !== undefined) body.dueDate = args.due_date;
    if (args.done_ratio !== undefined) body.doneRatio = args.done_ratio;

    const res = await opRequest("PATCH", `/api/v3/work_packages/${encodeURIComponent(args.work_package_id)}`, { body });
    if (!res.success) {
      return errorResult(res.error, {
        status: res.status,
        hint: res.status === 409 || /lock/i.test(String(res.error))
          ? "Lock version conflict: the work package changed since it was read. Re-read it with openproject_get_work_package and retry."
          : undefined,
      });
    }
    return textResult({ updated: true, work_package: summarizeWorkPackage(res.data) });
  }
);

// --- Tools: comments ----------------------------------------------------------------

server.registerTool(
  "openproject_add_comment",
  {
    description: "Add a comment to a work package. Returns the created comment (id, text, createdAt).",
    inputSchema: z.object({
      work_package_id: z.string().describe("Work package id"),
      comment: z.string().min(1).describe("Comment text"),
    }),
  },
  async ({ work_package_id, comment }) => {
    const res = await opRequest("POST", `/api/v3/work_packages/${encodeURIComponent(work_package_id)}/comments`, {
      body: { comment: { raw: comment } },
    });
    if (!res.success) return errorResult(res.error, { status: res.status });
    const c = res.data;
    return textResult({
      created: true,
      comment: {
        id: c.id,
        raw: (c.comment && c.comment.raw) || null,
        createdAt: c.createdAt || null,
        author: (c._embedded && c._embedded.author && c._embedded.author.title) || null,
      },
    });
  }
);

server.registerTool(
  "openproject_list_comments",
  {
    description: "List the comments of a work package (id, text, createdAt, author), newest handling left to the instance order.",
    inputSchema: z.object({
      work_package_id: z.string().describe("Work package id"),
      limit: z.number().int().min(1).max(100).default(50).describe("Maximum number of comments"),
    }),
  },
  async ({ work_package_id, limit }) => {
    const res = await fetchCollection(`/api/v3/work_packages/${encodeURIComponent(work_package_id)}/comments`, { limit });
    if (!res.success) return errorResult(res.error, { status: res.status });
    const comments = res.data.elements.map((c) => ({
      id: c.id,
      raw: (c.comment && c.comment.raw) || null,
      createdAt: c.createdAt || null,
      author: (c._embedded && c._embedded.author && c._embedded.author.title) || null,
    }));
    return textResult({ count: comments.length, total: res.data.total, comments });
  }
);

// --- Start -------------------------------------------------------------------------

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("OpenProject MCP server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});