# overleaf-mcp

MCP server for a self-hosted **Overleaf Community Edition** instance.

Overleaf CE exposes no official REST API, so this server talks to the
instance's internal APIs — the same HTTP endpoints the web UI uses — with
session-cookie authentication (email/password login + CSRF token). Entity ids
(the file tree) come from the real-time service, which is driven with plain
HTTP long-polling against its socket.io 0.9 endpoint (no socket.io
dependency). The endpoint contracts were verified against the
[overleaf/overleaf](https://github.com/overleaf/overleaf) source and against
a live instance, and are stable across recent CE versions (2024 → present).

## Environment

| Variable            | Required | Description                                   |
| ------------------- | -------- | --------------------------------------------- |
| `OVERLEAF_URL`      | yes      | Instance base URL, e.g. `https://overleaf.example.org` |
| `OVERLEAF_EMAIL`    | yes      | Account email used to log in                   |
| `OVERLEAF_PASSWORD` | yes      | Account password                               |

Credentials stay in your local client config (gitignored), never in this repo.

## Setup

```bash
cd overleaf && npm install
```

opencode configuration (`~/.config/opencode/opencode.jsonc`):

```jsonc
{
  "mcp": {
    "servers": {
      "overleaf": {
        "type": "local",
        "command": ["node", "~/.config/opencode/mcp/overleaf/server.js"],
        "environment": {
          "OVERLEAF_URL": "https://your-overleaf-instance",
          "OVERLEAF_EMAIL": "<your email>",
          "OVERLEAF_PASSWORD": "<your password>"
        }
      }
    }
  }
}
```

## Tools

| Tool                          | Description                                                                 |
| ----------------------------- | --------------------------------------------------------------------------- |
| `overleaf_list_projects`      | List owned/shared projects (filters: owned, shared, search, archived, trashed) |
| `overleaf_create_project`     | Create an empty project                                                      |
| `overleaf_rename_project`     | Rename a project                                                             |
| `overleaf_clone_project`      | Duplicate a project (backup before bulk edits)                              |
| `overleaf_trash_project`      | Move a project to the trash (recoverable)                                   |
| `overleaf_restore_project`    | Restore a trashed project                                                    |
| `overleaf_delete_project`     | Permanently delete a project (requires `confirm: true`)                     |
| `overleaf_list_files`         | List file paths in a project                                                 |
| `overleaf_read_file`          | Read a file (text as UTF-8, binary as base64, size-capped)                  |
| `overleaf_write_file`         | Create or fully overwrite a file (upsert; root and existing/new folders)    |
| `overleaf_create_folder`      | Create a folder and return its id                                           |
| `overleaf_rename_file`        | Rename a file or folder by path                                             |
| `overleaf_delete_file`        | Delete a file or folder subtree (requires `confirm: true`)                  |
| `overleaf_download_project_zip` | Download the whole project as a zip to the local filesystem               |

Project arguments accept either the 24-hex project id or the exact project
name (ambiguous/unknown names produce an actionable error). File arguments
accept paths like `main.tex` or `sections/intro.tex` (case-insensitive).

## How it works

- **Auth**: `GET /login` → CSRF token from the page meta tag → `POST /login`
  (passport local strategy, `Accept: application/json`) → session cookie kept
  in memory. Overleaf rotates the CSRF secret on login, so the server
  re-fetches a fresh token from the authenticated dashboard page (and retries
  once on a stale-token 403). Mutating requests carry the `x-csrf-token`
  header; the session is re-established automatically if the instance expires
  it.
- **File tree / entity ids**: the session HTTP API never exposes folder/doc/
  file ids, yet uploads require an explicit `folder_id` and rename/delete
  routes need entity ids. The real-time service fills the gap: connecting via
  socket.io 0.9 xhr-polling with the session cookie and `?projectId=<id>`
  makes the server auto-join and emit `joinProjectResponse` with the full
  project tree (every entity id). The server implements just enough of that
  wire protocol with plain HTTP long-polling — trees are cached per project
  (~1 min) and invalidated on writes.
- **Reads**: project zip export (`GET /Project/:id/download/zip`, which the
  server flushes to disk first — always current). Zips are cached per project
  for ~2 minutes and invalidated on every write; `refresh: true` forces a
  re-download.
- **Writes**: `POST /Project/:id/upload` (multipart, Uppy-compatible `qqfile`
  field, explicit `folder_id`) upserts by name — text-like files (`.tex`,
  `.bib`, …) become editable Overleaf documents, binaries become filestore
  files. Missing parent folders are created automatically; existing folders
  are resolved through the real-time tree.

## Known limitations

- **No compile trigger** — compiling stays in the web UI (the CLSI build flow
  is too version-fragile to wrap reliably).
- **No file move** — rename + write + delete covers the same ground.
- **Deleting is permanent** — `overleaf_delete_file` removes the entity from
  the tree immediately; only Overleaf's version history can undo it.
- **Real-time dependency** — writes and structure operations need the
  instance's `/socket.io` endpoint to be reachable (standard in every
  Overleaf deployment, since the web editor itself uses it). Reads fall back
  to the zip export if it is not.
- Login is rate-limited by the instance (default: 20 attempts/minute per IP) —
  the server logs in once per session, so this is rarely hit.