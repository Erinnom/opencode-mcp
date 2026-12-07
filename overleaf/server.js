#!/usr/bin/env node
"use strict";

// Overleaf MCP server — talks to the internal web API of a self-hosted
// Overleaf Community Edition instance (cookie session + CSRF token), because
// CE exposes no official REST API. Endpoint contracts were verified against
// the overleaf/overleaf source (services/web router tables, 2024 → present).
//
// Credentials come from the environment only, never from tool arguments:
//   OVERLEAF_URL       instance base URL, e.g. https://overleaf.example.org
//   OVERLEAF_EMAIL     account email
//   OVERLEAF_PASSWORD  account password

const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");
const { z } = require("zod");
const axios = require("axios");
const FormData = require("form-data");
const AdmZip = require("adm-zip");
const fs = require("node:fs");
const path = require("node:path");

// --- Configuration ------------------------------------------------------------

const OVERLEAF_URL = (process.env.OVERLEAF_URL || "").replace(/\/+$/, "");
if (!OVERLEAF_URL) {
  console.error("overleaf-mcp: OVERLEAF_URL environment variable is required");
  process.exit(1);
}

const EMAIL = process.env.OVERLEAF_EMAIL || "";
const PASSWORD = process.env.OVERLEAF_PASSWORD || "";
if (!EMAIL || !PASSWORD) {
  console.error(
    "overleaf-mcp: warning: OVERLEAF_EMAIL / OVERLEAF_PASSWORD are not set — " +
      "every tool call will fail until they are configured."
  );
}

const OBJECT_ID_RE = /^[0-9a-f]{24}$/i;
const REQUEST_TIMEOUT_MS = 120000;
const MAX_UPLOAD_BYTES = 48 * 1024 * 1024; // instances default to 50 MB
const ZIP_TTL_MS = 2 * 60 * 1000;
const ZIP_CACHE_MAX = 5;

// --- Cookie jar + CSRF ---------------------------------------------------------
// Overleaf CE authenticates with an express-session cookie and protects every
// mutating request with a csurf token. The token is published on every HTML
// page as <meta name="ol-csrfToken" content="...">; csurf also accepts it in
// the x-csrf-token header, which works for any method (including DELETE).

const cookies = new Map(); // name -> value
let csrfToken = null;
let sessionEstablished = false;

function absorbCookies(response) {
  const raw = response.headers && response.headers["set-cookie"];
  if (!raw) return;
  for (const cookie of Array.isArray(raw) ? raw : [raw]) {
    const pair = String(cookie).split(";")[0];
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (value === "") cookies.delete(name);
    else cookies.set(name, value);
  }
}

function cookieHeader() {
  return Array.from(cookies, ([k, v]) => `${k}=${v}`).join("; ");
}

// --- HTTP layer ------------------------------------------------------------------

const client = axios.create({
  maxRedirects: 0, // we inspect 3xx ourselves (a redirect to /login means "re-auth")
  validateStatus: () => true, // never throw on HTTP status; branch manually
  timeout: REQUEST_TIMEOUT_MS,
  maxContentLength: Infinity,
  maxBodyLength: Infinity,
});

class AuthExpiredError extends Error {
  constructor(message) {
    super(message || "Overleaf session expired");
    this.name = "AuthExpiredError";
  }
}

async function request(method, urlPath, { body, params, headers = {}, responseType } = {}) {
  const hdrs = { ...headers };
  if (cookies.size) hdrs.Cookie = cookieHeader();
  if (method !== "get" && method !== "head" && csrfToken) {
    hdrs["x-csrf-token"] = csrfToken;
  }
  let response;
  try {
    response = await client.request({
      method,
      url: `${OVERLEAF_URL}${urlPath}`,
      data: body,
      params,
      headers: hdrs,
      responseType,
    });
  } catch (error) {
    if (error.response) {
      response = error.response; // e.g. redirect handling quirks across axios versions
    } else {
      return { status: 0, headers: {}, data: null, error: error.message };
    }
  }
  absorbCookies(response);
  return {
    status: response.status,
    headers: response.headers || {},
    data: response.data,
  };
}

// A 3xx towards /login (or /register) or a 401 means the session is gone.
function isLoginRedirect(res) {
  if (res.status === 401) return true;
  if (res.status >= 300 && res.status < 400) {
    const location = String(res.headers.location || "");
    return /\/(login|register)/.test(location);
  }
  return false;
}

// --- Login ------------------------------------------------------------------------

// Overleaf regenerates the session on login (and can rotate it server-side),
// which also rotates the csurf secret — the pre-login token then gets a plain
// 403 "Forbidden" on every mutating request. Re-fetch a fresh token from an
// authenticated HTML page (the dashboard renders the same ol-csrfToken meta).
async function refreshCsrfToken() {
  const res = await request("get", "/project", { headers: { Accept: "text/html" } });
  if (res.status !== 200) return false;
  const match = String(res.data).match(/ol-csrfToken"\s+content="([^"]+)"/);
  if (!match) return false;
  csrfToken = match[1];
  return true;
}

async function login() {
  if (!EMAIL || !PASSWORD) {
    throw new Error(
      "OVERLEAF_EMAIL / OVERLEAF_PASSWORD are not set — configure them in the MCP server environment."
    );
  }
  cookies.clear();
  csrfToken = null;
  sessionEstablished = false;

  // 1. Fetch the login page: establishes the session cookie and publishes the CSRF token.
  const page = await request("get", "/login", { headers: { Accept: "text/html" } });
  if (page.status !== 200) {
    throw new Error(
      `Cannot load the Overleaf login page (HTTP ${page.status}${page.error ? `, ${page.error}` : ""}). Check OVERLEAF_URL.`
    );
  }
  const match = String(page.data).match(/ol-csrfToken"\s+content="([^"]+)"/);
  if (!match) {
    throw new Error(
      "No CSRF token found on the login page — the instance may not be a standard Overleaf Community Edition."
    );
  }
  csrfToken = match[1];

  // 2. Submit the credentials. Accept: application/json makes Overleaf answer
  //    with JSON ({redir: ...} on success, {message: ...} on failure) instead of a 302/HTML re-render.
  const form = new URLSearchParams({ email: EMAIL, password: PASSWORD, _csrf: csrfToken }).toString();
  const res = await request("post", "/login", {
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: form,
  });

  if (res.status >= 300 && res.status < 400) {
    sessionEstablished = true; // 302 after login = success path
  } else if (
    res.status === 200 &&
    res.data &&
    typeof res.data === "object" &&
    !Array.isArray(res.data)
  ) {
    const redir = res.data.redir;
    if (typeof redir === "string" && /^\/(login|register)/.test(redir)) {
      throw new Error(
        "Login was rejected (redirected back to " + redir + "). Check OVERLEAF_EMAIL / OVERLEAF_PASSWORD."
      );
    }
    // Any other redir (e.g. /project, /compromised-password) means the session is live.
    sessionEstablished = true;
  } else {
    const message = extractErrorMessage(res.data);
    throw new Error(
      `Login failed (HTTP ${res.status})${message ? `: ${message}` : ""}. Check OVERLEAF_EMAIL / OVERLEAF_PASSWORD.`
    );
  }

  // Pick up the post-login CSRF token (the login response rotates the secret).
  const refreshed = await refreshCsrfToken();
  if (!refreshed) {
    console.error(
      "overleaf-mcp: warning: could not refresh the CSRF token after login; " +
        "mutating calls may fail with 403 until the next login."
    );
  }
}

// Cheap authenticated call used to confirm the session actually works.
async function verifySession() {
  let res = await request("get", "/user/projects", { headers: { Accept: "application/json" } });
  if (res.status === 404) {
    res = await request("post", "/api/project", {
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: {},
    });
  }
  if (res.status === 404) return true; // neither endpoint exists; assume the login worked
  return !isLoginRedirect(res);
}

async function ensureLogin() {
  if (sessionEstablished) return;
  await login();
  const ok = await verifySession();
  if (!ok) {
    sessionEstablished = false;
    throw new Error("Login appeared to succeed but the session is not authenticated.");
  }
}

// Authenticated request with one automatic re-login on session expiry, plus a
// one-shot CSRF refresh + retry on 403 (stale token after server-side session
// rotation).
async function authedRequest(method, urlPath, opts) {
  await ensureLogin();
  let res = await request(method, urlPath, opts);
  if (isLoginRedirect(res)) {
    sessionEstablished = false;
    await login();
    res = await request(method, urlPath, opts);
    if (isLoginRedirect(res)) {
      throw new AuthExpiredError("Overleaf keeps redirecting to the login page — session could not be established.");
    }
  }
  if (res.status === 403 && method !== "get" && method !== "head") {
    if (await refreshCsrfToken()) {
      res = await request(method, urlPath, opts);
    }
  }
  return res;
}

// --- Error & response helpers ------------------------------------------------------

function extractErrorMessage(data) {
  if (data == null) return null;
  if (typeof data === "string") {
    const text = data.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    return text ? text.slice(0, 300) : null;
  }
  if (typeof data === "object" && !Array.isArray(data)) {
    if (data.message != null) {
      const m = data.message;
      if (typeof m === "string") return m.slice(0, 300);
      if (m && typeof m.text === "string") return m.text.slice(0, 300);
      return JSON.stringify(m).slice(0, 300);
    }
    if (data.error != null) {
      return typeof data.error === "string" ? data.error.slice(0, 300) : JSON.stringify(data.error).slice(0, 300);
    }
  }
  return null;
}

function httpError(res, action) {
  const message = extractErrorMessage(res.data);
  let hint = "";
  if (res.status === 404) hint = " Not found — wrong id, or this Overleaf version lacks the endpoint.";
  else if (res.status === 403) hint = " Forbidden — stale CSRF token or insufficient permissions.";
  else if (res.status === 429) hint = " Rate limited by the instance — wait a moment and retry.";
  return new Error(`${action} failed (HTTP ${res.status})${message ? `: ${message}` : ""}.${hint}`);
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

// Wrap a tool handler so Overleaf-side failures become actionable isError results.
async function run(fn) {
  try {
    return await fn();
  } catch (error) {
    return errorResult(error.message);
  }
}

// --- Zip cache (read path) ----------------------------------------------------------
// Overleaf's session API cannot read a single document by path (doc ids are only
// exposed over the real-time protocol), so reads go through the project zip
// export — flushed to disk by the server first, hence always up to date. The
// zip is cached per project for ZIP_TTL_MS and invalidated on every write.

const zipCache = new Map(); // projectId -> { zip, fetchedAt }

async function fetchZip(projectId, { force = false } = {}) {
  const hit = zipCache.get(projectId);
  if (!force && hit && Date.now() - hit.fetchedAt < ZIP_TTL_MS) return hit;
  const res = await authedRequest("get", `/Project/${encodeURIComponent(projectId)}/download/zip`, {
    responseType: "arraybuffer",
  });
  if (res.status !== 200) throw httpError(res, "Project zip download");
  const buf = Buffer.from(res.data);
  const entry = { zip: new AdmZip(buf), buf, fetchedAt: Date.now(), bytes: buf.length };
  zipCache.set(projectId, entry);
  while (zipCache.size > ZIP_CACHE_MAX) {
    const oldest = zipCache.keys().next().value;
    zipCache.delete(oldest);
  }
  return entry;
}

function invalidateZip(projectId) {
  zipCache.delete(projectId);
}

function normalizePath(p) {
  return String(p).replace(/^\.?\//, "");
}

function findZipEntry(zip, filePath) {
  const target = normalizePath(filePath);
  const entries = zip.getEntries().filter((e) => !e.isDirectory);
  return (
    entries.find((e) => normalizePath(e.entryName) === target) ||
    entries.find((e) => normalizePath(e.entryName).toLowerCase() === target.toLowerCase()) ||
    null
  );
}

const BINARY_EXTENSIONS = new Set([
  "pdf", "png", "jpg", "jpeg", "gif", "bmp", "webp", "tif", "tiff", "ico", "ps", "eps",
  "zip", "gz", "bz2", "xz", "7z", "rar", "tar", "class", "jar", "war", "o", "a", "so",
  "dll", "exe", "bin", "dat", "mp3", "mp4", "avi", "mov", "wav", "ogg", "webm", "wmv",
  "flv", "mkv", "otf", "ttf", "woff", "woff2", "eot", "sqlite", "db", "pyc", "swp",
]);

function isBinaryByExtension(filePath) {
  const ext = path.extname(filePath).slice(1).toLowerCase();
  return BINARY_EXTENSIONS.has(ext);
}

function decodeUtf8Strict(buf) {
  return new TextDecoder("utf-8", { fatal: true }).decode(buf);
}

function looksBinary(buf) {
  if (buf.includes(0)) return true;
  try {
    decodeUtf8Strict(buf);
    return false;
  } catch {
    return true;
  }
}

// --- Project resolution ---------------------------------------------------------------

// Folder id hints, per project: "dirPath" -> folder id. Seeded from the
// real-time tree and extended as folders are created, so nested writes don't
// need a fresh tree fetch per segment.
const folderIds = new Map(); // `${projectId}|${dirPath}` -> id

function folderCacheKey(projectId, dirPath) {
  return `${projectId}|${dirPath}`;
}

// Resolve a project reference: 24-hex id passes through, otherwise look the
// project up by exact (case-insensitive) name.
async function resolveProject(ref) {
  const trimmed = String(ref).trim();
  if (OBJECT_ID_RE.test(trimmed)) return { id: trimmed, name: null };
  const projects = await listAllProjects({});
  const needle = trimmed.toLowerCase();
  const exact = projects.filter((p) => p.name.toLowerCase() === needle);
  if (exact.length === 1) return { id: exact[0].id, name: exact[0].name };
  if (exact.length > 1) {
    throw new Error(`Ambiguous project name "${trimmed}": ${exact.map((p) => p.id).join(", ")}. Use the project id.`);
  }
  const near = projects.filter((p) => p.name.toLowerCase().includes(needle)).slice(0, 5);
  throw new Error(
    `No project named "${trimmed}".` + (near.length ? ` Close matches: ${near.map((p) => `${p.name} (${p.id})`).join(", ")}.` : "")
  );
}

// Fetch all projects the user can see (owned + shared), summarized.
// Primary endpoint: POST /api/project (dashboard JSON API, rich fields).
// Fallback: GET /user/projects (older/simpler, archived+trashed already excluded).
async function listAllProjects({ owned, shared, search } = {}) {
  const filters = {};
  if (owned) filters.ownedByUser = true;
  if (shared) filters.sharedWithUser = true;
  if (search) filters.search = search;

  const res = await authedRequest("post", "/api/project", {
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: { filters, sort: { by: "lastUpdated", order: "desc" } },
  });

  if (res.status === 200 && res.data && Array.isArray(res.data.projects)) {
    return res.data.projects.map((p) => ({
      id: String(p.id),
      name: p.name,
      accessLevel: p.accessLevel || null,
      lastUpdated: p.lastUpdated || null,
      archived: !!p.archived,
      trashed: !!p.trashed,
    }));
  }
  if (res.status !== 404) throw httpError(res, "Project listing");

  // Fallback for older instances without POST /api/project.
  const fallback = await authedRequest("get", "/user/projects", { headers: { Accept: "application/json" } });
  if (fallback.status !== 200) throw httpError(fallback, "Project listing");
  const list = (fallback.data && fallback.data.projects) || [];
  return list.map((p) => ({
    id: String(p._id),
    name: p.name,
    accessLevel: p.accessLevel || null,
    lastUpdated: null,
    archived: false,
    trashed: false,
  }));
}

// Extract an entity id from the many shapes Overleaf returns for
// addDoc/addFolder ({...}, {folder: {...}}, [folder, parentFolderId], ...).
function extractEntityId(data) {
  if (data == null || typeof data !== "object") return null;
  if (typeof data._id === "string") return data._id;
  if (data.folder && typeof data.folder._id === "string") return data.folder._id;
  if (Array.isArray(data)) {
    for (const item of data) {
      if (item && typeof item === "object" && typeof item._id === "string") return item._id;
    }
  }
  if (typeof data.id === "string") return data.id;
  return null;
}

// --- Tools: projects -------------------------------------------------------------------

const server = new McpServer(
  {
    name: "overleaf-mcp",
    version: "1.0.0",
    title: "Overleaf",
    description:
      "Manage a self-hosted Overleaf Community Edition instance: projects (list, create, rename, clone, trash, restore, delete) and their files (list, read, write, rename, delete, folders, zip download).",
  },
  {
    capabilities: { tools: {} },
    instructions:
      "Overleaf Community Edition tools. Typical flows: (1) overleaf_list_projects to find a project (accepts id or exact name); (2) overleaf_list_files then overleaf_read_file to inspect content (reads go through a cached project zip, ~2 min TTL, `refresh` to force); (3) overleaf_write_file to create or fully overwrite a file — it replaces the whole file, so read before editing; works at the project root and in existing or new subfolders. File structure: overleaf_create_folder / overleaf_rename_file / overleaf_delete_file (delete is permanent, needs confirm). Project lifecycle: overleaf_create_project / overleaf_rename_project / overleaf_clone_project / overleaf_trash_project (recoverable) / overleaf_restore_project / overleaf_delete_project (permanent, needs confirm). Entity ids for structure operations come from the instance's real-time service over socket.io polling; if that is unreachable, writes that need ids will report a clear error. Limitation: no compile trigger (compiling stays in the web UI); no file move (rename + write + delete covers it).",
  }
);

server.registerTool(
  "overleaf_list_projects",
  {
    description:
      "List Overleaf projects visible to the configured account (owned and shared), most recently updated first. Archived and trashed projects are hidden unless explicitly included. Returns id, name, accessLevel, lastUpdated, archived/trashed flags.",
    inputSchema: z.object({
      owned: z.boolean().optional().describe("Only projects owned by the account"),
      shared: z.boolean().optional().describe("Only projects shared with the account (not owned)"),
      search: z.string().optional().describe("Case-insensitive substring match on project names"),
      include_archived: z.boolean().default(false).describe("Include archived projects (default false)"),
      include_trashed: z.boolean().default(false).describe("Include trashed projects (default false)"),
      limit: z.number().int().min(1).max(500).default(100).describe("Maximum number of projects to return"),
    }),
  },
  async (args) =>
    run(async () => {
      const all = await listAllProjects({ owned: args.owned, shared: args.shared, search: args.search });
      let projects = all;
      if (!args.include_archived) projects = projects.filter((p) => !p.archived);
      if (!args.include_trashed) projects = projects.filter((p) => !p.trashed);
      const total = projects.length;
      projects = projects.slice(0, args.limit);
      return textResult({ count: projects.length, total_matching: total, projects });
    })
);

server.registerTool(
  "overleaf_create_project",
  {
    description:
      "Create a new empty Overleaf project and return its id. Add content afterwards with overleaf_write_file (it creates files, including .tex documents, on demand).",
    inputSchema: z.object({
      name: z.string().min(1).max(150).describe("Project name"),
    }),
  },
  async ({ name }) =>
    run(async () => {
      const res = await authedRequest("post", "/project/new", {
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: { projectName: name.trim() },
      });
      if (res.status !== 200) throw httpError(res, "Project creation");
      const projectId = res.data && (res.data.project_id || res.data._id);
      if (!projectId) throw new Error("Project creation returned an unexpected response (no project_id).");
      return textResult({ created: true, project_id: String(projectId), name: name.trim() });
    })
);

server.registerTool(
  "overleaf_rename_project",
  {
    description: "Rename a project.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      new_name: z.string().min(1).max(150).describe("New project name"),
    }),
  },
  async ({ project, new_name }) =>
    run(async () => {
      const { id } = await resolveProject(project);
      const res = await authedRequest("post", `/project/${encodeURIComponent(id)}/rename`, {
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: { newProjectName: new_name.trim() },
      });
      if (res.status !== 200) throw httpError(res, "Project rename");
      return textResult({ renamed: true, project_id: id, name: new_name.trim() });
    })
);

server.registerTool(
  "overleaf_clone_project",
  {
    description: "Duplicate a project (all files) into a new project owned by the account. Useful as a safe backup before bulk edits.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name to clone"),
      new_name: z.string().min(1).max(150).optional().describe("Name for the clone (default: Overleaf's \"Copy of ...\" naming)"),
    }),
  },
  async ({ project, new_name }) =>
    run(async () => {
      const { id } = await resolveProject(project);
      const body = new_name ? { projectName: new_name.trim() } : {};
      const res = await authedRequest("post", `/Project/${encodeURIComponent(id)}/clone`, {
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body,
      });
      if (res.status !== 200) throw httpError(res, "Project clone");
      const projectId = res.data && res.data.project_id;
      if (!projectId) throw new Error("Clone succeeded but returned no project_id.");
      return textResult({ cloned: true, project_id: String(projectId), name: (res.data && res.data.name) || new_name || null });
    })
);

server.registerTool(
  "overleaf_trash_project",
  {
    description: "Move a project to the trash (recoverable with overleaf_restore_project).",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
    }),
  },
  async ({ project }) =>
    run(async () => {
      const { id } = await resolveProject(project);
      const res = await authedRequest("post", `/project/${encodeURIComponent(id)}/trash`);
      if (res.status !== 200) throw httpError(res, "Trash project");
      invalidateZip(id);
      return textResult({ trashed: true, project_id: id, note: "Recoverable with overleaf_restore_project." });
    })
);

server.registerTool(
  "overleaf_restore_project",
  {
    description: "Restore a project from the trash (undo overleaf_trash_project).",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
    }),
  },
  async ({ project }) =>
    run(async () => {
      // resolveProject lists non-archived/non-trashed projects; a trashed project
      // must be referenced by id (or name with include_trashed semantics).
      const ref = String(project).trim();
      const id = OBJECT_ID_RE.test(ref) ? ref : (await resolveTrashedByName(ref)).id;
      const res = await authedRequest("delete", `/project/${encodeURIComponent(id)}/trash`);
      if (res.status !== 200) throw httpError(res, "Restore project");
      return textResult({ restored: true, project_id: id });
    })
);

// Name lookup that also considers trashed projects (for restore).
async function resolveTrashedByName(name) {
  const needle = String(name).toLowerCase();
  const res = await authedRequest("post", "/api/project", {
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: { filters: { search: name }, sort: { by: "lastUpdated", order: "desc" } },
  });
  if (res.status === 200 && res.data && Array.isArray(res.data.projects)) {
    const exact = res.data.projects.filter((p) => String(p.name).toLowerCase() === needle);
    if (exact.length === 1) return { id: String(exact[0].id), name: exact[0].name };
    if (exact.length > 1) throw new Error(`Ambiguous project name "${name}": ${exact.map((p) => p.id).join(", ")}. Use the project id.`);
  }
  throw new Error(`No project named "${name}" (even among trashed ones). Use the project id.`);
}

server.registerTool(
  "overleaf_delete_project",
  {
    description:
      "PERMANENTLY delete a project (bypasses the trash, cannot be undone). Requires confirm=true. Prefer overleaf_trash_project for reversible removal.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      confirm: z.boolean().describe("Must be set to true to confirm permanent deletion"),
    }),
  },
  async ({ project, confirm }) =>
    run(async () => {
      if (confirm !== true) {
        throw new Error("Refusing to delete: set confirm=true to permanently delete the project. Consider overleaf_trash_project instead (recoverable).");
      }
      const { id } = await resolveProject(project);
      const res = await authedRequest("delete", `/Project/${encodeURIComponent(id)}`);
      if (res.status !== 200) throw httpError(res, "Project deletion");
      invalidateZip(id);
      return textResult({ deleted: true, project_id: id, permanent: true });
    })
);

// --- Real-time project tree (socket.io 0.9 xhr-polling) ------------------------
// The session HTTP API never exposes entity ids (folders/docs/files), which
// would block root uploads, targeting pre-existing folders, and renaming or
// deleting existing entities. The real-time service does expose them: when a
// socket.io client connects with the session cookie and ?projectId=<id>, the
// server auto-joins the project and emits `joinProjectResponse` carrying the
// full project document (rootFolder tree with every entity id). Overleaf's
// real-time speaks socket.io 0.9 — a protocol simple enough to drive with
// plain HTTP long-polling, so no socket.io dependency is needed.
//
// Wire format (verified against a live instance):
//   GET /socket.io/1/?t=<ts>&projectId=<id>   → "sid:hb:timeout:transports"
//   GET /socket.io/1/xhr-polling/<sid>?j=<n>  → queued packets, "\u001e"-separated
//                                               chunks like "1::" (heartbeat)
//                                               or 5:::{"name":"…","args":[…]}
//   GET /socket.io/1/xhr-polling/<sid>?disconnect=1  → clean disconnect

const treeCache = new Map(); // projectId -> { project, fetchedAt }
const TREE_TTL_MS = 60 * 1000;

function parseSocketIoPackets(body) {
  // Each chunk is "<type>:<json>" or "<type>::<json>"; multiple packets are
  // separated by \u001e. We only care about event packets, so scan for the
  // first "{" in each chunk and parse from there.
  const events = [];
  for (const chunk of String(body).split("\u001e")) {
    const start = chunk.indexOf("{");
    if (start === -1) continue;
    try {
      const obj = JSON.parse(chunk.slice(start));
      if (obj && typeof obj.name === "string") events.push(obj);
    } catch {
      /* non-JSON chunk; ignore */
    }
  }
  return events;
}

async function fetchProjectTree(projectId) {
  // 1. handshake (session cookie authenticates; projectId selects the room)
  const hs = await authedRequest("get", "/socket.io/1/", {
    params: { t: Date.now(), projectId },
    headers: { Accept: "text/plain" },
  });
  if (hs.status !== 200 || typeof hs.data !== "string") {
    throw new Error(
      `Real-time handshake failed (HTTP ${hs.status}) — the instance's /socket.io endpoint is unreachable or not a standard Overleaf deployment.`
    );
  }
  const sid = hs.data.split(":")[0];
  if (!sid) throw new Error("Real-time handshake returned an unexpected payload.");

  // 2. long-poll until joinProjectResponse (or connectionRejected) arrives
  let project = null;
  let lastError = null;
  for (let poll = 1; poll <= 6 && !project; poll++) {
    const res = await authedRequest("get", `/socket.io/1/xhr-polling/${encodeURIComponent(sid)}`, {
      params: { j: poll },
      headers: { Accept: "text/plain" },
    });
    if (res.status !== 200) {
      lastError = new Error(`Real-time polling failed (HTTP ${res.status}).`);
      continue;
    }
    for (const event of parseSocketIoPackets(res.data)) {
      if (event.name === "connectionRejected") {
        const reason = (event.args && event.args[0] && event.args[0].message) || "unknown reason";
        throw new Error(`Real-time service rejected the connection: ${reason}.`);
      }
      if (event.name === "joinProjectResponse" && event.args && event.args[0]) {
        project = event.args[0].project;
      }
    }
  }

  // 3. clean up the socket (best effort)
  try {
    await authedRequest("get", `/socket.io/1/xhr-polling/${encodeURIComponent(sid)}`, {
      params: { disconnect: 1, t: Date.now() },
      headers: { Accept: "text/plain" },
    });
  } catch {
    /* disconnect is best effort */
  }

  if (!project) {
    throw new Error(
      "Real-time service did not return the project tree" +
        (lastError ? ` (${lastError.message})` : " within 6 polls") +
        ". Project writes that need entity ids will fail."
    );
  }
  if (!project.rootFolder || !project.rootFolder[0]) {
    throw new Error("Real-time project tree has no rootFolder — unexpected instance behaviour.");
  }
  return project;
}

// Cached project tree: { rootId, folders: Map<lowerPath,{id,path}>,
// entities: Map<lowerPath,{id,type,path}> }.
async function getTree(projectId) {
  const hit = treeCache.get(projectId);
  if (hit && Date.now() - hit.fetchedAt < TREE_TTL_MS) return hit.tree;
  const project = await fetchProjectTree(projectId);
  const folders = new Map();
  const entities = new Map();
  const root = project.rootFolder[0];
  const walk = (folder, prefix) => {
    for (const sub of folder.folders || []) {
      const p = prefix ? `${prefix}/${sub.name}` : sub.name;
      folders.set(p.toLowerCase(), { id: String(sub._id), type: "folder", path: p });
      walk(sub, p);
    }
    for (const doc of folder.docs || []) {
      const p = prefix ? `${prefix}/${doc.name}` : doc.name;
      entities.set(p.toLowerCase(), { id: String(doc._id), type: "doc", path: p });
    }
    for (const file of folder.fileRefs || []) {
      const p = prefix ? `${prefix}/${file.name}` : file.name;
      entities.set(p.toLowerCase(), { id: String(file._id), type: "file", path: p });
    }
  };
  walk(root, "");
  const tree = { rootId: String(root._id), folders, entities };
  treeCache.set(projectId, { tree, fetchedAt: Date.now() });
  return tree;
}

function invalidateTree(projectId) {
  treeCache.delete(projectId);
}

// Find a doc/file/folder by path (case-insensitive) via the real-time tree.
async function findEntityByPath(projectId, filePath) {
  const tree = await getTree(projectId);
  const key = normalizePath(filePath).toLowerCase();
  return tree.entities.get(key) || tree.folders.get(key) || null;
}

// --- Tools: files ------------------------------------------------------------------

const UPLOAD_ERROR_MESSAGES = {
  invalid_filename: "The file name is invalid (empty, longer than 150 characters, or contains unsafe characters).",
  duplicate_file_name: "A file with that name already exists and could not be replaced. Read it first with overleaf_read_file, or pick another name.",
  file_too_large: "The file exceeds the maximum upload size configured on this Overleaf instance.",
  project_has_too_many_files: "The project has reached the maximum number of entities allowed by this instance.",
  folder_not_found: "The target folder no longer exists (it may have been deleted concurrently).",
  invalid_upload_request: "The upload request was malformed.",
};

// Resolve the folder chain for a path, creating missing folders and reusing
// existing ones (their ids come from the real-time tree). Returns the target
// folder id — the project's root folder id when folderParts is empty.
async function ensureFolderPath(projectId, folderParts) {
  const tree = await getTree(projectId);
  let folderId = tree.rootId;
  let dirAcc = "";
  for (const part of folderParts) {
    dirAcc = dirAcc ? `${dirAcc}/${part}` : part;
    const key = folderCacheKey(projectId, dirAcc);
    if (folderIds.has(key)) {
      folderId = folderIds.get(key);
      continue;
    }
    const existing = tree.folders.get(dirAcc.toLowerCase());
    if (existing) {
      folderId = existing.id;
      folderIds.set(key, existing.id);
      continue;
    }
    // A file (not folder) sitting at this path blocks folder creation.
    if (tree.entities.has(dirAcc.toLowerCase())) {
      throw new Error(
        `Path "${dirAcc}" exists as a file, not a folder — cannot create a folder there. Rename or delete the file first (overleaf_rename_file / overleaf_delete_file).`
      );
    }
    const body = { name: part };
    if (folderId) body.parent_folder_id = folderId;
    const res = await authedRequest("post", `/project/${encodeURIComponent(projectId)}/folder`, {
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body,
    });
    if (res.status !== 200) {
      const msg = extractErrorMessage(res.data);
      throw new Error(`Could not create folder "${dirAcc}" (HTTP ${res.status})${msg ? `: ${msg}` : ""}.`);
    }
    const newId = extractEntityId(res.data);
    if (!newId) {
      throw new Error(`Folder "${dirAcc}" was created but Overleaf returned no id, so files cannot be placed inside it.`);
    }
    folderIds.set(key, newId);
    folderId = newId;
  }
  return folderId;
}

// Upsert a file by uploading it (multipart field `qqfile`, Uppy-compatible)
// into an explicit target folder. Overleaf replaces same-name entities in the
// target folder: text-like files become editable documents, binaries become
// filestore files. folderId is always explicit (the upload endpoint rejects
// uploads without one — the root folder id comes from the real-time tree).
async function uploadFileToProject(projectId, folderId, fileName, buffer) {
  const form = new FormData();
  form.append("qqfile", buffer, { filename: fileName, contentType: "application/octet-stream" });
  form.append("name", fileName);
  const res = await authedRequest("post", `/Project/${encodeURIComponent(projectId)}/upload`, {
    body: form,
    params: { folder_id: folderId },
    headers: { ...form.getHeaders(), Accept: "application/json" },
  });
  invalidateZip(projectId);
  invalidateTree(projectId);
  if (res.status === 422 && res.data && typeof res.data === "object" && res.data.error) {
    throw new Error(UPLOAD_ERROR_MESSAGES[res.data.error] || `Upload rejected: ${res.data.error}`);
  }
  if (res.status !== 200) throw httpError(res, "File upload");
  if (res.data && res.data.success === false) {
    throw new Error(UPLOAD_ERROR_MESSAGES[res.data.error] || "Upload rejected by the server.");
  }
  return res.data && typeof res.data === "object" ? res.data : {};
}

server.registerTool(
  "overleaf_list_files",
  {
    description:
      "List the files in an Overleaf project as paths (documents and binary files). Folders are not listed separately — they are implied by path prefixes (e.g. 'figures/logo.png' means a figures/ folder exists).",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
    }),
  },
  async ({ project }) =>
    run(async () => {
      const { id, name } = await resolveProject(project);
      const res = await authedRequest("get", `/project/${encodeURIComponent(id)}/entities`, {
        headers: { Accept: "application/json" },
      });
      if (res.status === 200 && res.data && Array.isArray(res.data.entities)) {
        return textResult({ project_id: id, project_name: name, count: res.data.entities.length, files: res.data.entities });
      }
      if (res.status !== 404) throw httpError(res, "File listing");
      // Fallback for older instances: derive the file list from the project zip.
      const { zip } = await fetchZip(id, { force: true });
      const files = zip
        .getEntries()
        .filter((e) => !e.isDirectory)
        .map((e) => ({ path: normalizePath(e.entryName), type: isBinaryByExtension(e.entryName) ? "file" : "doc" }));
      return textResult({ project_id: id, project_name: name, count: files.length, files, source: "zip (entities endpoint unavailable)" });
    })
);

server.registerTool(
  "overleaf_read_file",
  {
    description:
      "Read a file from an Overleaf project. Text files are returned as UTF-8 content (truncated at max_bytes with a `truncated` flag); binary files are returned as base64 when they fit within max_bytes, otherwise an error points to overleaf_download_project_zip. Reads are served from a per-project zip cache (~2 min TTL, refreshed automatically after writes) — pass refresh=true to force a fresh download.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      path: z.string().describe("File path inside the project, e.g. 'main.tex' or 'figures/logo.png'"),
      max_bytes: z.number().int().min(1024).max(4194304).default(262144).describe("Maximum content size to return (default 256 KiB)"),
      refresh: z.boolean().default(false).describe("Bypass the zip cache and re-download the project"),
    }),
  },
  async ({ project, path: filePath, max_bytes, refresh }) =>
    run(async () => {
      const { id } = await resolveProject(project);
      const { zip } = await fetchZip(id, { force: refresh });
      const entry = findZipEntry(zip, filePath);
      if (!entry) {
        const sample = zip.getEntries().filter((e) => !e.isDirectory).slice(0, 25).map((e) => normalizePath(e.entryName));
        throw new Error(`File "${filePath}" not found in the project.` + (sample.length ? ` Available (first ${sample.length}): ${sample.join(", ")}` : " The project appears to be empty."));
      }
      const buf = entry.getData();
      const size = buf.length;

      let text = null;
      if (!isBinaryByExtension(filePath)) {
        try {
          const decoded = decodeUtf8Strict(buf);
          if (!decoded.includes("\0")) text = decoded;
        } catch {
          text = null; // invalid UTF-8 → binary
        }
      }

      if (text === null) {
        if (size > max_bytes) {
          throw new Error(`Binary file "${filePath}" is ${size} bytes, above max_bytes (${max_bytes}). Use overleaf_download_project_zip to fetch the whole project, or raise max_bytes (max 4 MiB).`);
        }
        return textResult({ project_id: id, path: normalizePath(filePath), type: "binary", size_bytes: size, content_base64: buf.toString("base64") });
      }

      const textBytes = Buffer.byteLength(text, "utf8");
      const truncated = textBytes > max_bytes;
      const content = truncated ? Buffer.from(text, "utf8").subarray(0, max_bytes).toString("utf8") : text;
      return textResult({ project_id: id, path: normalizePath(filePath), type: "text", size_bytes: size, truncated, content });
    })
);

server.registerTool(
  "overleaf_write_file",
  {
    description:
      "Create or fully overwrite a file in an Overleaf project (upsert by name — there is no partial edit, so read the file first and write the complete new content). Text-like files (.tex, .bib, .cls, …) become editable Overleaf documents; binary files (pass content_base64) become filestore files. Works at the project root and inside existing or new subfolders (missing parent folders are created automatically).",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      path: z.string().describe("Target file path, e.g. 'main.tex' or 'sections/intro.tex'"),
      content: z.string().optional().describe("UTF-8 text content (for text files). Provide exactly one of content / content_base64."),
      content_base64: z.string().optional().describe("Base64-encoded binary content (for images, pdfs, …). Provide exactly one of content / content_base64."),
    }),
  },
  async ({ project, path: filePath, content, content_base64 }) =>
    run(async () => {
      const hasContent = content !== undefined;
      const hasBase64 = content_base64 !== undefined;
      if (hasContent === hasBase64) {
        throw new Error("Provide exactly one of `content` (text) or `content_base64` (binary).");
      }
      const normalized = normalizePath(filePath);
      const segments = normalized.split("/").filter((s) => s.length > 0);
      if (!segments.length) throw new Error("Invalid empty file path.");
      if (segments.some((s) => s === ".." || s === ".")) throw new Error(`Invalid path "${filePath}": relative paths without '..' segments only.`);
      const fileName = segments.pop();
      const folderParts = segments;

      const buffer = hasContent ? Buffer.from(content, "utf8") : Buffer.from(content_base64, "base64");
      if (!buffer.length) throw new Error("The provided content is empty after decoding.");
      if (buffer.length > MAX_UPLOAD_BYTES) {
        throw new Error(`File is ${buffer.length} bytes, above the ${MAX_UPLOAD_BYTES}-byte safety limit for uploads.`);
      }

      const { id } = await resolveProject(project);
      const folderId = await ensureFolderPath(id, folderParts);
      const info = await uploadFileToProject(id, folderId, fileName, buffer);
      return textResult({
        written: true,
        project_id: id,
        path: normalized,
        bytes: buffer.length,
        entity_id: info.entity_id || null,
        entity_type: info.entity_type || null,
        note: "Content fully replaced the previous file. The project zip cache was invalidated.",
      });
    })
);

server.registerTool(
  "overleaf_create_folder",
  {
    description:
      "Create a folder in an Overleaf project and return its id. Existing folders can be targeted by overleaf_write_file directly via their paths — this tool is only needed when the folder id itself is required (e.g. as a parent for further nesting).",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      name: z.string().min(1).max(150).describe("Folder name"),
      parent_folder_id: z.string().optional().describe("Id of an existing parent folder (omit for the project root)"),
    }),
  },
  async ({ project, name, parent_folder_id }) =>
    run(async () => {
      const { id } = await resolveProject(project);
      const body = { name: name.trim() };
      if (parent_folder_id) body.parent_folder_id = parent_folder_id;
      const res = await authedRequest("post", `/project/${encodeURIComponent(id)}/folder`, {
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body,
      });
      if (res.status !== 200) {
        const msg = extractErrorMessage(res.data);
        throw new Error(`Folder creation failed (HTTP ${res.status})${msg ? `: ${msg}` : ""}. A folder with this name may already exist.`);
      }
      const folderId = extractEntityId(res.data);
      if (!folderId) throw new Error("Folder created but no id was returned in the response.");
      invalidateTree(id);
      return textResult({ created: true, project_id: id, folder_id: folderId, name: name.trim() });
    })
);

// Rename a doc, file or folder by path. The rename route only changes the
// entity's own name — the path prefix (parent folder) is untouched.
server.registerTool(
  "overleaf_rename_file",
  {
    description:
      "Rename a file or folder in an Overleaf project (path must be exact, case-insensitive match). For folders, only the folder's own name changes — everything inside keeps its relative position. Invalidates the caches.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      path: z.string().describe("Current path of the file/folder, e.g. 'main.tex' or 'sections'"),
      new_name: z.string().min(1).max(150).describe("New name (basename only, no slashes)"),
    }),
  },
  async ({ project, path: filePath, new_name }) =>
    run(async () => {
      if (new_name.includes("/")) throw new Error("new_name must be a basename without slashes.");
      const { id } = await resolveProject(project);
      const entity = await findEntityByPath(id, filePath);
      if (!entity) {
        throw new Error(`No file or folder at "${filePath}" in the project.`);
      }
      const res = await authedRequest("post", `/project/${encodeURIComponent(id)}/${entity.type}/${encodeURIComponent(entity.id)}/rename`, {
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: { name: new_name.trim() },
      });
      if (res.status !== 204 && res.status !== 200) throw httpError(res, "Rename");
      invalidateZip(id);
      invalidateTree(id);
      const parent = entity.path.includes("/") ? entity.path.slice(0, entity.path.lastIndexOf("/")) : "";
      const newPath = parent ? `${parent}/${new_name.trim()}` : new_name.trim();
      return textResult({ renamed: true, project_id: id, old_path: entity.path, new_path: newPath, entity_type: entity.type });
    })
);

// Delete a doc, file or folder by path. Folder deletion removes the whole
// subtree (Overleaf drops the folder reference; children go with it).
server.registerTool(
  "overleaf_delete_file",
  {
    description:
      "Permanently delete a file or folder from an Overleaf project (not recoverable via the API — the project's version history is the only undo). Deleting a folder deletes everything inside it. Requires confirm=true.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      path: z.string().describe("Path of the file/folder to delete, e.g. 'old-sections'"),
      confirm: z.boolean().describe("Must be set to true to confirm the deletion"),
    }),
  },
  async ({ project, path: filePath, confirm }) =>
    run(async () => {
      if (confirm !== true) {
        throw new Error("Refusing to delete: set confirm=true. Deletion is permanent (only Overleaf's version history can undo it).");
      }
      const { id } = await resolveProject(project);
      const entity = await findEntityByPath(id, filePath);
      if (!entity) {
        throw new Error(`No file or folder at "${filePath}" in the project.`);
      }
      const res = await authedRequest("delete", `/project/${encodeURIComponent(id)}/${entity.type}/${encodeURIComponent(entity.id)}`);
      if (res.status !== 204 && res.status !== 200) throw httpError(res, "Delete");
      invalidateZip(id);
      invalidateTree(id);
      return textResult({ deleted: true, project_id: id, path: entity.path, entity_type: entity.type, subtree: entity.type === "folder" });
    })
);

server.registerTool(
  "overleaf_download_project_zip",
  {
    description:
      "Download the full project as a zip (LaTeX sources + binary files) and save it to the local filesystem where this MCP server runs. Returns the saved path and size.",
    inputSchema: z.object({
      project: z.string().describe("Project id or exact project name"),
      dest_path: z.string().optional().describe("Destination file path. Default: ./overleaf-<project-id>.zip in the server's working directory."),
    }),
  },
  async ({ project, dest_path }) =>
    run(async () => {
      const { id } = await resolveProject(project);
      const { buf } = await fetchZip(id, { force: true });
      const dest = dest_path ? path.resolve(dest_path) : path.join(process.cwd(), `overleaf-${id}.zip`);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, buf);
      return textResult({ saved_to: dest, size_bytes: buf.length, project_id: id });
    })
);

// --- Start ----------------------------------------------------------------------------

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Overleaf MCP server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
