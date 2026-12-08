"""Standard-library SMTP and IMAPClient adapters."""

from contextlib import contextmanager, suppress
from socket import timeout
from smtplib import SMTP, SMTP_SSL, SMTPAuthenticationError, SMTPException, SMTPResponseException
import ssl

from imapclient import IMAPClient

from .mime import MailError

SPECIAL = {
    "inbox": {"inbox", "收件箱"},
    "sent": {"sent", "sent items", "sent messages", "已发送", "已发送邮件"},
    "drafts": {"drafts", "草稿箱", "草稿"},
    "trash": {"trash", "deleted items", "deleted messages", "垃圾箱", "已删除"},
    "junk": {"junk", "spam", "垃圾邮件"},
    "archive": {"archive", "all mail", "归档", "存档"},
}


def decode_flags(raw):
    return [value.decode("ascii", errors="replace") if isinstance(value, bytes) else str(value) for value in raw]


def folders(client, account):
    aliases, fallback, result = {}, {}, []
    for flags, separator, name in client.list_folders():
        values = decode_flags(flags)
        if isinstance(separator, bytes):
            separator = separator.decode("ascii", errors="replace")
        if "\\Noselect" in values:
            continue
        result.append({"name": name, "flags": values, "delimiter": separator})
        for role, names in SPECIAL.items():
            if "\\" + role.lower() in {flag.lower() for flag in values}:
                aliases.setdefault(role, name)
            if name.rsplit(separator or "/", 1)[-1].casefold() in names:
                fallback.setdefault(role, name)
    names = {item["name"] for item in result}
    for account_role, name in account.folders.items():
        if name in names:
            aliases[account_role] = name
    roles = fallback | aliases
    for row in result:
        row["role"] = next((role for role, mapped in roles.items() if mapped == row["name"]), None)
    return result, roles


def resolve_folder(client, account, name):
    listing, aliases = folders(client, account)
    if name in aliases:
        return aliases[name]
    if name in {item["name"] for item in listing}:
        return name
    raise MailError("mailbox_unavailable")


def validate_folder(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 128 or any(
        ord(c) < 32 or ord(c) == 127 for c in name
    ):
        raise MailError("invalid_folder")


def credential(account):
    try:
        value = account.credential_file.read_text(encoding="utf-8").rstrip("\r\n")
        if not value or len(value) > 16000:
            raise MailError("credential_unavailable")
        return value
    except (OSError, UnicodeError):
        raise MailError("credential_unavailable") from None


class Protocols:
    def __init__(self, timeout_seconds):
        self.timeout = timeout_seconds
        self.tls = ssl.create_default_context()
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2

    @contextmanager
    def imap(self, account):
        host = account.imap_host
        try:
            client = IMAPClient(host, port=account.imap_port, ssl=True, ssl_context=self.tls, timeout=self.timeout)
            client.normalise_times = False
        except (OSError, IMAPClient.Error):
            raise MailError("connection_failed") from None
        try:
            try:
                secret = credential(account)
                if account.auth == "oauth2":
                    client.oauth2_login(account.username, secret)
                else:
                    client.login(account.username, secret)
                if client.has_capability("ID"):
                    client.id_({"name": "Mail MCP", "version": "0.1"})
            except IMAPClient.Error:
                raise MailError("authentication_failed") from None
            try:
                yield client
            except IMAPClient.Error:
                raise MailError("imap_operation_failed") from None
            except (OSError, timeout):
                raise MailError("connection_failed") from None
        finally:
            with suppress(OSError, IMAPClient.Error):
                client.logout()

    @contextmanager
    def smtp(self, account):
        try:
            if account.smtp_tls == "implicit":
                client = SMTP_SSL(account.smtp_host, account.smtp_port, timeout=self.timeout, context=self.tls)
            else:
                client = SMTP(account.smtp_host, account.smtp_port, timeout=self.timeout)
        except (OSError, SMTPException):
            raise MailError("connection_failed") from None
        try:
            try:
                client.ehlo()
                if account.smtp_tls == "starttls":
                    client.starttls(context=self.tls)
                    client.ehlo()
                secret = credential(account)
                if account.auth == "oauth2":
                    client.auth("XOAUTH2", lambda challenge=None: (
                        f"user={account.username}\x01auth=Bearer {secret}\x01\x01" if challenge is None else ""
                    ))
                else:
                    client.login(account.username, secret)
            except SMTPAuthenticationError:
                raise MailError("authentication_failed") from None
            except (OSError, SMTPException):
                raise MailError("connection_failed") from None
            yield client
        finally:
            # Closing avoids a failed QUIT overriding the positive DATA reply.
            with suppress(OSError, SMTPException):
                client.close()


def smtp_send(protocols, account, recipients, raw):
    phase = "before_data"
    try:
        with protocols.smtp(account) as client:
            smtp_utf8 = not (account.address.isascii() and all(address.isascii() for address in recipients))
            if smtp_utf8 and not client.has_extn("smtputf8"):
                return "failed", "smtp_utf8_unsupported"
            opts = ["SMTPUTF8", "BODY=8BITMIME"] if smtp_utf8 else []
            code, _ = client.mail(account.address, opts)
            if not 200 <= code < 300:
                return "failed", f"smtp_mail_{code}"
            for recipient in recipients:
                code, _ = client.rcpt(recipient)
                if not 200 <= code < 300:
                    return "failed", f"smtp_recipient_{code}"
            phase = "data"
            code, _ = client.data(raw)
            return ("accepted", None) if 200 <= code < 300 else ("failed", f"smtp_data_{code}")
    except SMTPResponseException as exc:
        return "failed", f"smtp_status_{exc.smtp_code}"
    except MailError as exc:
        return "failed", str(exc)
    except (OSError, SMTPException):
        return ("unknown", "send_result_unknown") if phase == "data" else ("failed", "connection_failed")
