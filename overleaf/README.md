# overleaf-mcp

MCP server for a self-hosted **Overleaf Community Edition** instance.

Overleaf CE exposes no official REST API, so this server talks to the
instance's internal web API — the same HTTP endpoints the web UI uses — with
session-cookie authentication (email/password login + CSRF token). The
endpoint contracts were verified against the [overleaf/overleaf](https://github.com/overleaf/overleaf)
source and are stable across recent CE versions (2024 → present).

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
| `overleaf_write_file`         | Create or fully overwrite a file (upsert; auto-creates missing folders)     |
| `overleaf_create_folder`      | Create a folder and return its id                                           |
| `overleaf_download_project_zip` | Download the whole project as a zip to the local filesystem               |

Project arguments accept either the 24-hex project id or the exact project
name (ambiguous/unknown names produce an actionable error).

## How it works

- **Auth**: `GET /login` → CSRF token from the page meta tag → `POST /login`
  (passport local strategy, `Accept: application/json`) → session cookie kept
  in memory. Mutating requests carry the `x-csrf-token` header. The session is
  re-established automatically once if the instance expires it.
- **Reads**: Overleaf's session API cannot fetch a single document by path
  (document ids live only in the real-time protocol), so reads go through the
  project zip export (`GET /Project/:id/download/zip`, which the server flushes
  to disk first — always current). Zips are cached per project for ~2 minutes
  and invalidated on every write; `refresh: true` forces a re-download.
- **Writes**: `POST /Project/:id/upload` (multipart, Uppy-compatible `qqfile`
  field) upserts by name — text-like files (`.tex`, `.bib`, …) become editable
  Overleaf documents, binaries become filestore files.

## Known limitations

- **No compile trigger** — compiling stays in the web UI (the CLSI build flow
  is too version-fragile to wrap reliably).
- **Pre-existing files/folders cannot be renamed, moved or deleted** through
  this server: those routes exist but require entity ids that Overleaf only
  exposes over its real-time WebSocket protocol. Overwrite files instead, or
  manage structure in the web UI.
- **Only folders created via this server** can be write targets (same id
  limitation); writing into a pre-existing subfolder fails with an actionable
  error.
- Login is rate-limited by the instance (default: 20 attempts/minute per IP) —
  the server logs in once per session, so this is rarely hit.
