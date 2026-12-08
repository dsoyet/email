"""Private SQLite mailbox index and SMTP operation journal."""

from base64 import urlsafe_b64encode, b64decode
from contextlib import contextmanager, closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from .mime import MailError

SCHEMA = """
CREATE TABLE IF NOT EXISTS mailbox(
 account TEXT NOT NULL, folder TEXT NOT NULL, validity INTEGER NOT NULL, uidnext INTEGER NOT NULL,
 updated TEXT, last_error TEXT, partial INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(account,folder)
);
CREATE TABLE IF NOT EXISTS message(
 id TEXT PRIMARY KEY, account TEXT NOT NULL, folder TEXT NOT NULL, validity INTEGER NOT NULL,
 uid INTEGER NOT NULL, date TEXT NOT NULL, flags TEXT NOT NULL, mail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS message_folder ON message(account,folder,validity,uid);
CREATE INDEX IF NOT EXISTS message_date ON message(account,date DESC,id DESC);
CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(id UNINDEXED, subject, body, sender, recipient, cc, tokenize='trigram');
CREATE TABLE IF NOT EXISTS relation(ref TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(ref,id));
CREATE INDEX IF NOT EXISTS relation_message ON relation(id);
CREATE TABLE IF NOT EXISTS delivery(
 op TEXT PRIMARY KEY, owner TEXT NOT NULL, account TEXT NOT NULL, idem TEXT NOT NULL, digest TEXT NOT NULL,
 msgid TEXT NOT NULL, state TEXT NOT NULL, archive TEXT, error TEXT, updated TEXT NOT NULL,
 UNIQUE(owner,account,idem)
);
CREATE TABLE IF NOT EXISTS audit(
 at TEXT NOT NULL, request TEXT NOT NULL, subject TEXT NOT NULL, account TEXT,
 tool TEXT NOT NULL, outcome TEXT NOT NULL, elapsed_ms INTEGER NOT NULL
);
"""


def utc_now():
    return datetime.now(timezone.utc)


def encoded(value):
    return urlsafe_b64encode(json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()).decode()


def decoded(value, label):
    try:
        if not isinstance(value, str) or not 0 < len(value) <= 1024:
            raise ValueError
        return json.loads(b64decode(value, altchars=b"-_", validate=True))
    except (ValueError, TypeError, UnicodeError):
        raise MailError(label) from None


def mail_key(account, folder, validity, uid):
    return encoded([account, folder, validity, uid])


def parse_key(identity):
    value = decoded(identity, "invalid_message_id")
    if not isinstance(value, list) or len(value) != 4:
        raise MailError("invalid_message_id")
    account, folder, validity, uid = value
    if not isinstance(account, str) or not isinstance(folder, str) or any(
        type(num) is not int or not 0 < num < 2**32 for num in (validity, uid)
    ):
        raise MailError("invalid_message_id")
    return account, folder, validity, uid


def event_date(value):
    try:
        date = datetime.fromisoformat(value)
        if date.utcoffset() is None:
            raise ValueError
        return date.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        raise MailError("invalid_time_range") from None


class Store:
    def __init__(self, state):
        state = Path(state)
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = state / "mail.sqlite3"
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        if os.name != "nt":
            self.path.chmod(0o600)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 1:
                raise MailError("database_version_unsupported")
            if version == 0:
                db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA + "\nPRAGMA user_version=1;\nCOMMIT;")
            db.execute("UPDATE delivery SET state='unknown',error='restart_during_submission' WHERE state='sending'")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    def mailbox(self, account, folder=None):
        sql = "SELECT * FROM mailbox WHERE account=?"
        args = [account]
        if folder is not None:
            sql += " AND folder=?"
            args.append(folder)
        with self.connection() as db:
            return [dict(row) for row in db.execute(sql + " ORDER BY folder", args)]

    def statistics(self, account):
        with self.connection() as db:
            rows = db.execute("""SELECT folder, COUNT(*) AS messages,
                SUM(NOT EXISTS (SELECT 1 FROM json_each(flags) WHERE value='\\Seen')) AS unread
                FROM message WHERE account=? GROUP BY folder ORDER BY folder""", (account,)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def drop(db, ids):
        db.executemany("DELETE FROM message WHERE id=?", ((key,) for key in ids))
        db.executemany("DELETE FROM search WHERE id=?", ((key,) for key in ids))
        db.executemany("DELETE FROM relation WHERE id=?", ((key,) for key in ids))

    def retain(self, account, folder, validity, uidnext, flags, data, *, partial):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT id,validity,uid FROM message WHERE account=? AND folder=?",
                               (account, folder)).fetchall()
            self.drop(db, [row["id"] for row in prior if row["validity"] != validity or row["uid"] not in flags])
            for uid, seen_flags in flags.items():
                key = mail_key(account, folder, validity, uid)
                db.execute("UPDATE message SET flags=? WHERE id=?", (json.dumps(seen_flags), key))
            for uid, stamp, mail in data:
                key = mail_key(account, folder, validity, uid)
                db.execute("INSERT OR REPLACE INTO message VALUES (?,?,?,?,?,?,?,?)",
                           (key, account, folder, validity, uid, stamp, json.dumps(flags[uid]), json.dumps(mail)))
                db.execute("DELETE FROM search WHERE id=?", (key,))
                db.execute("INSERT INTO search VALUES (?,?,?,?,?,?)", (key, *(mail[field] for field in (
                    "subject", "body", "sender", "recipient", "cc"
                ))))
                db.execute("DELETE FROM relation WHERE id=?", (key,))
                refs = set(mail["references"] + mail["in_reply_to"] + [mail["message_id"]]) - {None}
                db.executemany("INSERT INTO relation VALUES (?,?)", ((ref, key) for ref in refs))
            db.execute("""INSERT INTO mailbox VALUES (?,?,?,?,?,NULL,?)
                       ON CONFLICT(account,folder) DO UPDATE SET validity=excluded.validity,
                       uidnext=excluded.uidnext, updated=excluded.updated, last_error=NULL, partial=excluded.partial""",
                       (account, folder, validity, uidnext, utc_now().isoformat(), int(partial)))

    def fault(self, account, folder, code):
        with self.connection() as db:
            db.execute("""INSERT INTO mailbox VALUES (?,?,0,0,NULL,?,1)
                       ON CONFLICT(account,folder) DO UPDATE SET last_error=excluded.last_error""",
                       (account, folder, code))

    def clear_fault(self, account, folder):
        with self.connection() as db:
            db.execute("DELETE FROM mailbox WHERE account=? AND folder=? AND validity=0", (account, folder))

    def known(self, account, folder, validity, uids):
        with self.connection() as db:
            return {row["uid"] for row in db.execute(
                "SELECT uid FROM message WHERE account=? AND folder=? AND validity=?", (account, folder, validity)
            )} & set(uids)

    def invalidate_folder(self, account, folder):
        with self.connection() as db:
            ids = [row["id"] for row in db.execute("SELECT id FROM message WHERE account=? AND folder=?", (account, folder))]
            self.drop(db, ids)
            db.execute("DELETE FROM mailbox WHERE account=? AND folder=?", (account, folder))

    def update_flags(self, key, flags):
        with self.connection() as db:
            db.execute("UPDATE message SET flags=? WHERE id=?", (json.dumps(flags), key))

    def remove(self, key):
        with self.connection() as db:
            self.drop(db, [key])

    def read(self, key, *, body=True):
        with self.connection() as db:
            row = db.execute("SELECT * FROM message WHERE id=?", (key,)).fetchone()
        return self.pack(row, body=body) if row else None

    @staticmethod
    def pack(row, *, body=False):
        mail = json.loads(row["mail"])
        if not body:
            mail.pop("headers", None)
            mail.pop("body", None)
        mail["flags"] = json.loads(row["flags"])
        return mail | {key: row[key] for key in ("id", "account", "folder", "date")}

    def select(self, accounts, filters, limit, cursor=None):
        if not accounts:
            return {"items": [], "next_cursor": None}
        marks = ",".join("?" for _ in accounts)
        conditions, values = [f"message.account IN ({marks})"], list(accounts)
        for key, field in (("folder", "folder"), ("message_id", "json_extract(mail,'$.message_id')")):
            if filters.get(key) is not None:
                conditions.append(f"{field}=?")
                values.append(filters[key])
        for key in ("sender", "recipient", "cc", "subject"):
            if value := filters.get(key):
                conditions.append(f"instr(lower(json_extract(mail,'$.{key}')),lower(?))>0")
                values.append(value)
        if value := filters.get("text"):
            if len(value) >= 3:
                conditions.append("id IN (SELECT id FROM search WHERE search MATCH ?)")
                values.append('"' + value.replace('"', '""') + '"')
            else:
                conditions.append("instr(lower(json_extract(mail,'$.body')),lower(?))>0")
                values.append(value)
        for key, op in (("start", ">="), ("end", "<")):
            if value := filters.get(key):
                conditions.append(f"date {op} ?")
                values.append(event_date(value))
        for key, flag in (("read", "\\Seen"), ("starred", "\\Flagged")):
            if filters.get(key) is not None:
                conditions.append(("EXISTS" if filters[key] else "NOT EXISTS") +
                                  " (SELECT 1 FROM json_each(flags) WHERE value=?)")
                values.append(flag)
        if filters.get("has_attachments") is not None:
            conditions.append("json_array_length(json_extract(mail,'$.attachments'))" +
                              (">0" if filters["has_attachments"] else "=0"))
        fingerprint = hashlib.sha256(json.dumps([sorted(accounts), filters], sort_keys=True).encode()).hexdigest()
        if cursor:
            page = decoded(cursor, "invalid_cursor")
            if not isinstance(page, list) or len(page) != 3 or page[0] != fingerprint:
                raise MailError("invalid_cursor")
            conditions.append("(date,id) < (?,?)")
            values.extend(page[1:])
        with self.connection() as db:
            result = db.execute(
                "SELECT * FROM message WHERE " + " AND ".join(conditions) + " ORDER BY date DESC,id DESC LIMIT ?",
                (*values, limit + 1),
            ).fetchall()
        next_cursor = encoded([fingerprint, result[limit-1]["date"], result[limit-1]["id"]]) if len(result) > limit else None
        return {"items": [self.pack(row) for row in result[:limit]], "next_cursor": next_cursor}

    def thread(self, key, account, limit):
        with self.connection() as db:
            rows = db.execute("""WITH RECURSIVE linked(id) AS (
                    SELECT ?
                    UNION
                    SELECT target.id FROM linked JOIN relation source ON source.id=linked.id
                    JOIN relation target ON target.ref=source.ref
                    JOIN message m ON m.id=target.id AND m.account=?
                    LIMIT 500
                ) SELECT message.* FROM linked JOIN message USING(id) WHERE account=? ORDER BY date,id LIMIT ?""",
                (key, account, account, limit)).fetchall()
        return [self.pack(row) for row in rows]

    def delivery(self, owner, account, idem, digest, msgid):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM delivery WHERE owner=? AND account=? AND idem=?", (owner, account, idem)).fetchone()
            if existing:
                if existing["digest"] != digest:
                    raise MailError("idempotency_conflict")
                return dict(existing), False
            op = uuid4().hex
            db.execute("INSERT INTO delivery VALUES(?,?,?,?,?,?,?,NULL,NULL,?)",
                       (op, owner, account, idem, digest, msgid, "sending", utc_now().isoformat()))
            return dict(op=op, msgid=msgid, state="sending", archive=None, error=None), True

    def set_delivery(self, op, state, archive=None, error=None):
        with self.connection() as db:
            db.execute("UPDATE delivery SET state=?,archive=?,error=?,updated=? WHERE op=?",
                       (state, archive, error, utc_now().isoformat(), op))

    def delivery_status(self, actor, account, op):
        with self.connection() as db:
            row = db.execute("SELECT * FROM delivery WHERE owner=? AND account=? AND op=?", (actor, account, op)).fetchone()
        if not row:
            raise MailError("send_operation_not_found")
        return dict(row)

    def audit(self, request, actor, account, tool, result, ms):
        with self.connection() as db:
            db.execute("INSERT INTO audit VALUES(?,?,?,?,?,?,?)",
                       (utc_now().isoformat(), request, actor, account, tool, result, ms))

    def status(self, account, ttl):
        boxes = self.mailbox(account)
        if not boxes:
            return {"data_state": "unavailable", "sync_at": None, "folders": []}
        recent = utc_now() - timedelta(seconds=ttl)
        times = [box["updated"] for box in boxes if box["updated"]]
        state = "unavailable"
        if times:
            state = "live" if all(b["updated"] and not b["last_error"] and
                                  datetime.fromisoformat(b["updated"]) >= recent for b in boxes) else "cached"
        with self.connection() as db:
            deliveries = dict(db.execute("SELECT state,COUNT(*) FROM delivery WHERE account=? GROUP BY state", (account,)))
        return {"data_state": state, "sync_at": min(times, default=None), "folders": boxes,
                "coverage_complete": all(not b["partial"] and not b["last_error"] for b in boxes),
                "deliveries": deliveries}
