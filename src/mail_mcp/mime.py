"""Bounded RFC 5322 and MIME parsing without executing content."""

from datetime import timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, make_msgid, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import PurePosixPath
import re

from pydantic import Field

from .config import Strict


class MailError(Exception):
    pass


class AttachmentRef(Strict):
    message: str = Field(max_length=1024)
    part: int = Field(ge=0, le=200)


class Envelope(Strict):
    to: list[str] = Field(default_factory=list, max_length=50)
    cc: list[str] = Field(default_factory=list, max_length=50)
    bcc: list[str] = Field(default_factory=list, max_length=50)
    subject: str = Field(default="", max_length=998)
    text: str = Field(default="", max_length=200000)
    html: str | None = Field(default=None, max_length=200000)
    reply_to: str | None = Field(default=None, max_length=320)
    attachments: list[AttachmentRef] = Field(default_factory=list, max_length=12)


class TextOnly(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "head", "template", "iframe", "svg"}:
            self.hidden += 1
        if tag in {"p", "br", "li", "tr", "div"} and not self.hidden:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "head", "template", "iframe", "svg"} and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def address_list(values):
    addresses = []
    for label, address in getaddresses(values, strict=True):
        if not address or len(address) > 320 or not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", address):
            continue
        addresses.append((label, address))
    return addresses


def safe_filename(value):
    filename = PurePosixPath(str(value or "").replace("\\", "/")).name
    filename = "".join(c for c in filename if c.isprintable() and c not in {'"', '<', '>', ':', '|', '?', '*'})
    return filename.strip(" .")[:160] or "attachment"


def ids(value):
    return re.findall(r"<[^<>\s]{1,254}>", str(value or ""))[:80]


def parse_message(raw, limit):
    if len(raw) > limit:
        raise MailError("message_too_large")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    bodies, parts = [], []
    for item in msg.walk():
        if item.is_multipart():
            continue
        kind = item.get_content_type()
        disposition = item.get_content_disposition()
        cid = str(item.get("Content-ID", ""))
        name = item.get_filename()
        value = item.get_payload(decode=True) or b""
        if disposition == "attachment" or name or cid or kind not in {"text/plain", "text/html"}:
            if len(parts) < 200:
                parts.append(({"part": len(parts), "name": safe_filename(name), "mime_type": kind,
                               "size": len(value), "content_id": cid or None, "inline": disposition == "inline" or bool(cid)}, value))
        else:
            try:
                text = value.decode(item.get_content_charset() or "utf-8", errors="replace")
            except LookupError:
                text = value.decode("utf-8", errors="replace")
            if kind == "text/html":
                parser = TextOnly()
                parser.feed(text)
                text = "".join(parser.parts)
            bodies.append((kind, text))
    body = "\n".join(value for kind, value in bodies if kind == "text/plain")
    if not body:
        body = "\n".join(value for _, value in bodies)
    headers = {}
    for name, value in msg.items():
        key = name.lower()
        if key in {"subject", "from", "to", "cc", "reply-to", "date", "message-id", "references", "in-reply-to", "list-id"}:
            headers.setdefault(key, []).append(str(value)[:2000])
    date = None
    try:
        parsed = parsedate_to_datetime(str(msg["Date"]))
        if parsed.tzinfo:
            date = parsed.astimezone(timezone.utc).isoformat()
    except (AttributeError, ValueError, TypeError, IndexError):
        pass
    return {
        "subject": str(msg.get("Subject", ""))[:998],
        "sender": str(msg.get("From", ""))[:2000],
        "recipient": str(msg.get("To", ""))[:2000],
        "cc": str(msg.get("Cc", ""))[:2000],
        "sent_at": date, "message_id": next(iter(ids(msg.get("Message-ID"))), None),
        "in_reply_to": ids(msg.get("In-Reply-To")), "references": ids(msg.get("References")),
        "headers": headers, "body": body[:500000], "attachments": [meta for meta, _ in parts],
    }, parts


def compose(account, env, *, message_id=None, parent=None, attachments=(), draft=False):
    message = EmailMessage(policy=policy.SMTP)
    recipients = []
    for attr, header in (("to", "To"), ("cc", "Cc"), ("bcc", "Bcc")):
        values = getattr(env, attr)
        flat = address_list(values)
        if len(flat) != len(values):
            raise MailError("invalid_recipient")
        recipients.extend(address for _, address in flat)
        if flat and (header != "Bcc" or draft):
            message[header] = ", ".join(values)
    if not recipients and not draft or len(recipients) > 100:
        raise MailError("invalid_recipient")
    message["From"] = account.address
    if account.display_name:
        from email.headerregistry import Address

        message.replace_header("From", Address(display_name=account.display_name, addr_spec=account.address))
    message["Subject"] = env.subject
    message["Message-ID"] = message_id or make_msgid(domain=account.address.rsplit("@", 1)[-1])
    from email.utils import formatdate

    message["Date"] = formatdate(localtime=False)
    if env.reply_to:
        if len(address_list([env.reply_to])) != 1:
            raise MailError("invalid_reply_to")
        message["Reply-To"] = env.reply_to
    if parent and parent["message_id"]:
        message["In-Reply-To"] = parent["message_id"]
        message["References"] = " ".join(dict.fromkeys(parent["references"] + [parent["message_id"]]))
    message.set_content(env.text)
    if env.html is not None:
        message.add_alternative(env.html, subtype="html")
    for meta, raw in attachments:
        major, minor = meta["mime_type"].split("/", 1)
        message.add_attachment(raw, maintype=major, subtype=minor, filename=meta["name"])
    return message, list(dict.fromkeys(recipients))
