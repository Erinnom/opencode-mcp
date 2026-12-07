# openproject-mcp

MCP connector for an [OpenProject](https://www.openproject.org/) instance (API v3).
Query and manage work packages, projects and comments; read reference data
(statuses, types, priorities, users).

## Tools

| Tool | Purpose |
|---|---|
| `openproject_get_current_user` | Authenticated user profile |
| `openproject_list_projects` | List projects (id, identifier, name, active) |
| `openproject_get_project` | One project by id or identifier |
| `openproject_list_work_packages` | Query work packages: project scope, text/ID search (`subjectOrId`), status, open/closed, assignee, priority, type, updated-since, sorting, pagination |
| `openproject_get_work_package` | Full work package incl. description and `lockVersion` |
| `openproject_create_work_package` | Create in a project (type/status/assignee/priority resolved by name or id) |
| `openproject_update_work_package` | PATCH fields; `lockVersion` fetched automatically when omitted |
| `openproject_add_comment` | Add a comment to a work package |
| `openproject_list_comments` | List a work package's comments |
| `openproject_list_statuses` | Work package statuses (id, name, closed?) |
| `openproject_list_types` | Work package types (id, name) |
| `openproject_list_priorities` | Priorities (id, name) |
| `openproject_list_users` | Users (id, name, mail) — for assignee resolution |

## Setup

1. Install dependencies: `npm install`
2. Create an API key in OpenProject: **My account → Access tokens → API → Generate**.
   (One key per user; regenerating invalidates the old one.)
3. Configure the server (example for `opencode.jsonc`):

```jsonc
{
  "mcp": {
    "servers": {
      "openproject": {
        "type": "local",
        "command": ["node", "~/.config/opencode/mcp/openproject/server.js"],
        "environment": {
          "OPENPROJECT_URL": "https://openproject.example.org",
          "OPENPROJECT_API_KEY": "<your-api-key>"
        }
      }
    }
  }
}
```

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `OPENPROJECT_URL` | yes | Instance base URL, no trailing slash |
| `OPENPROJECT_API_KEY` | one of the two | API key from *My account → Access tokens* (sent as HTTP Basic `apikey:<key>`) |
| `OPENPROJECT_BEARER_TOKEN` | one of the two | OAuth2 access token (sent as `Bearer`). Note: OAuth tokens expire (~2 h), the API key does not |

The API key is the recommended auth: it does not expire. Never pass credentials
as tool arguments — they only ever come from the environment.

## Notes

- Filters/sorting/pagination follow the OpenProject API v3 conventions
  (see https://www.openproject.org/docs/api/filters/ and /example/).
- Updates use optimistic locking (`lockVersion`); it is refetched automatically
  when not provided, but a concurrent edit between fetch and PATCH can still
  cause a conflict — just retry.
- Clearing a field (e.g. removing a due date) is not exposed; use the web UI.
- Custom fields are not exposed yet; the underlying API supports them via the
  work package form resource if needed later.