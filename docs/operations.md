# Operations

## Provider configuration

| Preset | IMAP TLS 993 | SMTP TLS 465 |
| --- | --- | --- |
| qq | imap.qq.com | smtp.qq.com |
| 163 | imap.163.com | smtp.163.com |
| 126 | imap.126.com | smtp.126.com |
| aliyun | imap.qiye.aliyun.com | smtp.qiye.aliyun.com |
| tencent-enterprise | imap.exmail.qq.com | smtp.exmail.qq.com |
| netease-enterprise | imaphz.qiye.163.com | smtphz.qiye.163.com |

Overrides can select a different provider host or use SMTP STARTTLS on 587.
TLS always validates the server certificate. Credential files contain an
app password by default. XOAUTH2 uses an externally maintained access token
file. Token issuance and refresh for mailbox providers are outside the service.
Provider account policies can require enabling IMAP/SMTP in the web UI.

## Synchronization and recovery

The service continuously refreshes only configured folders over the history
window. Each poll performs a bounded UID and flag census, fetches bodies only
for previously uncached messages, and reconciles UIDVALIDITY, deletion and
movement. Optional IMAP IDLE watches Inbox. Polling remains the fallback and
maintains other folders. CONDSTORE and QRESYNC are not implemented. Each
snapshot reports update time, cached/live/unavailable and scope limits.

The database uses WAL and user_version migrations. Back up with SQLite's
online backup API, or stop the systemd service and back up the database
with its WAL files and permissions preserved. Restore inside the existing
private state directory before restarting the service. Backups contain
private mailbox data and require restricted, encrypted storage. The message
cache may be rebuilt from IMAP. Retain the SMTP journal when rebuilding
because it protects against duplicate sends after a restart.

The service stores attachment metadata and streams payloads from IMAP on
request. Attachments up to 32 KiB can be returned inline. Larger attachments
get a five-minute single-use URL that requires the same OAuth subject,
account permission and valid token. A client that cannot attach a bearer
token to the URL needs a compatible authenticated downloader.

## Submission and safety

`send_email` and related tools require an idempotency key. Identical repeat
requests return the stored operation, even after a restart. Conflicting
requests with the same key are denied. A lost SMTP connection during DATA
leaves the outcome unknown. Use `get_send_status` with optional Sent
Message-ID verification; a Sent match is evidence, and still does not prove
recipient delivery. Unknown operations are never resent automatically.

Use the provider-managed Sent policy for providers that save a copy. The
alternative append policy first searches Sent for the generated Message-ID.
An archive failure does not resubmit the email. Draft update appends the
new draft before trying to move the old draft to Trash. Moves use UID MOVE
or copy followed by a targeted UIDPLUS expunge. A partial move reports that
copying succeeded and removal is unconfirmed. Purge requires UIDPLUS.

## Logs

The MCP service emits request IDs, tool names, account aliases, result
codes and durations. It avoids logging message contents, recipient lists,
credentials, or attachment tickets. The SQLite audit stores authenticated
subjects and corresponding operation results. Access to the database is
restricted to the service owner and system operators.

[Provider settings for Alibaba Mail](https://help.aliyun.com/zh/document_detail/36576.html) · [Provider settings overview](https://help.aliyun.com/zh/cow/user-guide/configure-email-server-for-commonly-used-mailbox)
