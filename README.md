# Mail MCP

An IMAP/SMTP mail service for OAuth-authenticated MCP clients. The service
indexes configured folders in SQLite FTS5 and performs mailbox changes
through the configured provider. Mail bodies and attachments are untrusted.

## Development

```sh
uv sync --locked
uv run pytest -q
uv run ruff check
uv run mail-mcp --config config.example.toml
```

The default bind address is loopback. Put the service behind HTTPS and a
dedicated Authelia client. Configure accounts in a separate TOML or JSON
file, and put each app password or OAuth access token in its own
service-readable file. See [operations](docs/operations.md).

## MCP tools

| Category | Tools |
| --- | --- |
| Accounts | list_accounts, get_account_status, get_mailbox_statistics |
| Read and search | list_emails, search_emails, read_email, read_thread, get_email_headers |
| Send | send_email, reply_email, reply_all, forward_email, get_send_status |
| Drafts | create_draft, list_drafts, read_draft, update_draft, send_draft, delete_draft |
| State | mark_as_read, mark_as_unread, set_flag, move_email, copy_email, archive_email, trash_email, delete_email, purge_email |
| Folders | list_folders, create_folder, rename_folder, delete_folder |
| Attachments | list_attachments, get_attachment |

Search returns newest first with a cursor tied to the search filters and
authorized accounts. Dates are offset-qualified ISO 8601. Message handles
encode the account, folder, UIDVALIDITY and UID. Reading and attachment
retrieval use IMAP `BODY.PEEK`, so they do not set Seen. Mail content never
triggers other tools. HTML is converted to inert text for reading.

Use `mail:read` for data access. Send, draft, modify, folder, delete and purge
are distinct scopes. Every account has its own user allowlist and scope
allowlist. The authenticated Authelia username determines account access.
A mutation also requires its own explicit OAuth scope.

The project uses IMAPClient and standard Python SMTP/MIME APIs. The bearer
verification pattern is adapted from the existing Trading MCP authentication
code, including RS256, issuer, audience, token purpose, client, expiry and
scope checks.
