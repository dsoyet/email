"""Mail domain operations shared by the MCP and maintenance entry points."""

from contextlib import contextmanager
from datetime import timedelta, timezone
from email import policy
from email.parser import BytesParser
from email.utils import make_msgid
import hashlib
import json
from threading import BoundedSemaphore, Event, Lock, Thread
from time import sleep

from .mime import MailError, address_list, compose, parse_message
from .protocols import Protocols, decode_flags, folders, resolve_folder, smtp_send, validate_folder
from .store import Store, mail_key, parse_key, utc_now

BATCH = 80


class MailService:
    def __init__(self, config, protocols=None):
        self.config = config
        self.store = Store(config.state_dir)
        self.protocols = protocols or Protocols(config.timeout)
        self.accounts = {item.id: item for item in config.accounts}
        self.locks = {key: Lock() for key in self.accounts}
        self.slots = BoundedSemaphore(config.connections)
        self.stop = Event()
        self.workers = []
        self.smtp_state = {}

    def start(self):
        for account in self.accounts.values():
            worker = Thread(target=self.background, args=(account,), daemon=True, name="mail-sync-" + account.id)
            self.workers.append(worker)
            worker.start()

    def close(self):
        self.stop.set()
        for worker in self.workers:
            worker.join(timeout=2)

    def authorize(self, subject, scopes, account_id, scope):
        account = self.accounts.get(account_id)
        if account is None or subject not in account.subjects or scope not in scopes or scope not in account.permissions:
            raise MailError("permission_denied")
        return account

    def visible(self, subject, scopes):
        return [account for account in self.accounts.values() if subject in account.subjects
                and "mail:read" in scopes and "mail:read" in account.permissions]

    @contextmanager
    def slot(self):
        if not self.slots.acquire(timeout=2):
            raise MailError("rate_limited")
        try:
            yield
        finally:
            self.slots.release()

    @contextmanager
    def connection(self, account):
        with self.slot(), self.protocols.imap(account) as client:
            yield client

    def background(self, account):
        while not self.stop.is_set():
            self.sync(account)
            if account.prefer_idle and self.idle(account):
                continue
            self.stop.wait(account.sync_interval)

    def idle(self, account):
        try:
            with self.connection(account) as client:
                if not client.has_capability("IDLE"):
                    return False
                client.select_folder("INBOX", readonly=True)
                client.idle()
                try:
                    remaining = account.sync_interval
                    while remaining > 0 and not self.stop.is_set():
                        wait = min(remaining, 4)
                        if client.idle_check(timeout=wait):
                            break
                        remaining -= wait
                finally:
                    client.idle_done()
            return True
        except MailError:
            return False

    def sync(self, account):
        with self.locks[account.id]:
            try:
                with self.connection(account) as client:
                    listing, role_map = folders(client, account)
                    names = {x["name"] for x in listing}
                    requested = sorted({role_map.get(name, name) for name in account.sync_folders} & names)
                    for folder in requested:
                        if self.stop.is_set():
                            return
                        try:
                            self.sync_folder(client, account, folder)
                        except (MailError, KeyError, ValueError, OSError):
                            self.store.fault(account.id, folder, "sync_failed")
                    self.store.clear_fault(account.id, "@connection")
            except MailError as exc:
                self.store.fault(account.id, "@connection", str(exc))

    def sync_folder(self, client, account, folder):
        info = client.select_folder(folder, readonly=True)
        validity, uidnext = int(info[b"UIDVALIDITY"]), int(info[b"UIDNEXT"])
        floor = (utc_now() - timedelta(days=account.history_days)).date()
        full = sorted(set(client.search(["SINCE", floor])))
        uids = full[-account.max_sync_messages:]
        partial = len(full) > len(uids)
        known = self.store.known(account.id, folder, validity, uids)
        flags, additions = {}, []
        try:
            for start in range(0, len(uids), BATCH):
                batch = uids[start:start+BATCH]
                metadata = client.fetch(batch, ["FLAGS", "RFC822.SIZE", "INTERNALDATE"])
                for uid, info in metadata.items():
                    if uid in batch:
                        flags[uid] = decode_flags(info[b"FLAGS"])
                new = [uid for uid in batch if uid in flags and uid not in known]
                bodies, expected_size = [], 0
                for uid in new:
                    info = metadata[uid]
                    size = info[b"RFC822.SIZE"]
                    if size > self.config.max_message_bytes:
                        partial = True
                        continue
                    if bodies and (expected_size + size > 4*1024*1024 or len(bodies) == 10):
                        additions.extend(self.index_batch(client, metadata, bodies))
                        bodies, expected_size = [], 0
                    bodies.append(uid)
                    expected_size += size
                if bodies:
                    additions.extend(self.index_batch(client, metadata, bodies))
        except MailError:
            if not flags:
                raise
            # The prior snapshot remains intact until a full census completes.
            raise MailError("sync_failed") from None
        self.store.retain(account.id, folder, validity, uidnext, flags, additions, partial=partial)

    def index_batch(self, client, metadata, uids):
        rows = client.fetch(uids, [f"BODY.PEEK[]<0.{self.config.max_message_bytes + 1}>"])
        for uid in uids:
            raw = self.body_bytes(rows.get(uid, {}))
            mail, _ = parse_message(raw, self.config.max_message_bytes)
            date = metadata[uid][b"INTERNALDATE"]
            if date.tzinfo is None:
                date = date.astimezone()
            yield uid, date.astimezone(timezone.utc).isoformat(), mail

    def peek(self, client, uid):
        row = client.fetch([uid], [f"BODY.PEEK[]<0.{self.config.max_message_bytes + 1}>"]).get(uid, {})
        return self.body_bytes(row)

    def body_bytes(self, row):
        raw = next((val for key, val in row.items() if key.startswith(b"BODY[]") and isinstance(val, bytes)), None)
        if raw is None:
            raise MailError("message_not_found")
        if len(raw) > self.config.max_message_bytes:
            raise MailError("message_too_large")
        return raw

    def select_key(self, client, account, identity, *, readonly=True):
        key_account, folder, validity, uid = parse_key(identity)
        if key_account != account.id:
            raise MailError("permission_denied")
        matches = client.select_folder(folder, readonly=readonly)
        if int(matches.get(b"UIDVALIDITY", 0)) != validity:
            raise MailError("mailbox_uid_changed")
        if uid not in client.get_flags([uid]):
            raise MailError("message_not_found")
        return folder, uid

    def live_read(self, account, identity):
        with self.connection(account) as client:
            _, uid = self.select_key(client, account, identity)
            return parse_message(self.peek(client, uid), self.config.max_message_bytes)

    def read(self, account, identity):
        if parse_key(identity)[0] != account.id:
            raise MailError("permission_denied")
        cached = self.store.read(identity)
        if cached:
            status = self.store.status(account.id, 2 * account.sync_interval)
            return cached | {"data_state": status["data_state"], "sync_at": status["sync_at"],
                             "content_trust": "untrusted_email_content"}
        mail, _ = self.live_read(account, identity)
        return mail | {"id": identity, "data_state": "live", "content_trust": "untrusted_email_content"}

    def attachment(self, account, identity, part):
        _, parts = self.live_read(account, identity)
        if not 0 <= part < len(parts):
            raise MailError("attachment_not_found")
        meta, raw = parts[part]
        if len(raw) > self.config.max_attachment_bytes:
            raise MailError("attachment_too_large")
        return meta, raw

    def get_folders(self, account):
        with self.connection(account) as client:
            listing, _ = folders(client, account)
        return listing

    def folder_action(self, account, action, name, destination=None):
        validate_folder(name)
        with self.connection(account) as client:
            if action == "create":
                client.create_folder(name)
            else:
                listing, roles = folders(client, account)
                if name.casefold() == "inbox" or name in roles.values():
                    raise MailError("protected_folder")
                if name not in {item["name"] for item in listing}:
                    raise MailError("mailbox_unavailable")
                if action == "rename":
                    validate_folder(destination)
                    client.rename_folder(name, destination)
                else:
                    # Empty folders only. A separate delete permission is still required.
                    count = client.folder_status(name, ["MESSAGES"]).get(b"MESSAGES")
                    if count != 0:
                        raise MailError("folder_not_empty")
                    client.delete_folder(name)
                self.store.invalidate_folder(account.id, name)
        return {"folder": name, "destination": destination}

    @staticmethod
    def purge(client, uid):
        if not client.has_capability("UIDPLUS"):
            raise MailError("uid_expunge_unsupported")
        client.add_flags([uid], ["\\Deleted"], silent=True)
        client.expunge([uid])

    @classmethod
    def move(cls, client, uid, target):
        if client.has_capability("MOVE"):
            client.move([uid], target)
            return
        if not client.has_capability("UIDPLUS"):
            raise MailError("uid_move_unsupported")
        client.copy([uid], target)
        try:
            cls.purge(client, uid)
        except Exception:
            raise MailError("move_copy_succeeded_removal_unconfirmed") from None

    def mutate(self, account, identity, action, destination=None, value=True):
        with self.connection(account) as client:
            folder, uid = self.select_key(client, account, identity, readonly=False)
            if action in {"read", "flag"}:
                flag = "\\Seen" if action == "read" else "\\Flagged"
                setter = client.add_flags if value else client.remove_flags
                result = setter([uid], [flag])
                if uid in result:
                    self.store.update_flags(identity, decode_flags(result[uid]))
            elif action == "purge":
                self.purge(client, uid)
                self.store.remove(identity)
            else:
                target = resolve_folder(client, account, destination)
                if target == folder and action != "copy":
                    return {"message": identity, "result": "already_in_folder"}
                if action == "copy":
                    client.copy([uid], target)
                else:
                    self.move(client, uid, target)
                    self.store.remove(identity)
        return {"message": identity, "result": "applied"}

    def add_or_replace_draft(self, account, env, source, attachments):
        draft = compose(account, env, attachments=attachments, draft=True)[0]
        raw = draft.as_bytes(policy=policy.SMTP)
        if len(raw) > self.config.max_message_bytes:
            raise MailError("message_too_large")
        with self.connection(account) as client:
            dest = resolve_folder(client, account, "drafts")
            if source:
                folder, uid = self.select_key(client, account, source, readonly=False)
                if folder != dest:
                    raise MailError("not_a_draft")
                if not client.has_capability("MOVE") and not client.has_capability("UIDPLUS"):
                    raise MailError("uid_move_unsupported")
                trash = resolve_folder(client, account, "trash")
            ref = self.append_with_key(client, account, dest, raw, str(draft["Message-ID"]), ("\\Draft",))
            replaced = True
            if source:
                try:
                    client.select_folder(dest, readonly=False)
                    self.move(client, uid, trash)
                    self.store.remove(source)
                except Exception:
                    replaced = False
            return {"message": ref, "previous_draft_removed": replaced if source else None,
                    "data_state": "live"}

    @staticmethod
    def append_with_key(client, account, folder, raw, message_id, flags=()):
        reply = client.append(folder, raw, flags)
        import re

        match = re.search(rb"APPENDUID\s+(\d+)\s+(\d+)", reply or b"")
        if not match:
            info = client.select_folder(folder, readonly=True)
            matches = client.search(["HEADER", "Message-ID", message_id])
            if len(matches) != 1:
                return None
            validity, uid = int(info[b"UIDVALIDITY"]), matches[0]
        else:
            validity, uid = (int(value) for value in match.groups())
        return mail_key(account.id, folder, validity, uid)

    def check_draft(self, account, key):
        return parse_message(self.draft_bytes(account, key), self.config.max_message_bytes)

    def draft_bytes(self, account, key):
        with self.connection(account) as client:
            draft = resolve_folder(client, account, "drafts")
            folder, uid = self.select_key(client, account, key)
            if folder != draft:
                raise MailError("not_a_draft")
            return self.peek(client, uid)

    def send_draft(self, actor, account, identity, idem):
        raw_draft = self.draft_bytes(account, identity)
        draft = BytesParser(policy=policy.SMTP).parsebytes(raw_draft)
        recipients = [address for _, address in address_list(
            [str(value) for field in ("To", "Cc", "Bcc") for value in draft.get_all(field, [])]
        )]
        if not 1 <= len(recipients) <= 100:
            raise MailError("invalid_recipient")
        for field in ("Bcc", "From", "Sender", "Return-Path", "Message-ID"):
            del draft[field]
        draft["From"] = account.address
        stamp = make_msgid(domain=account.address.rsplit("@", 1)[-1])
        draft["Message-ID"] = stamp
        digest = hashlib.sha256(b"draft\x00" + raw_draft).hexdigest()
        return self.deliver(actor, account, idem, stamp, recipients, draft.as_bytes(policy=policy.SMTP), digest)

    def send(self, actor, account, env, idem, parent=None, attachments=(), source=None):
        stamp = make_msgid(domain=account.address.rsplit("@", 1)[-1])
        message, recipients = compose(account, env, message_id=stamp, parent=parent, attachments=attachments)
        raw = message.as_bytes(policy=policy.SMTP)
        digest = hashlib.sha256(json.dumps(
            [env.model_dump(), source, parent and parent["message_id"],
             [(m["name"], hashlib.sha256(b).hexdigest()) for m, b in attachments]],
            sort_keys=True, separators=(",", ":")
        ).encode()).hexdigest()
        return self.deliver(actor, account, idem, stamp, recipients, raw, digest)

    def deliver(self, actor, account, idem, stamp, recipients, raw, digest):
        if not isinstance(idem, str) or not 1 <= len(idem) <= 128:
            raise MailError("invalid_idempotency_key")
        if len(raw) > self.config.max_message_bytes:
            raise MailError("message_too_large")
        with self.slot():
            row, created = self.store.delivery(actor, account.id, idem, digest, stamp)
            if not created:
                return self.public_delivery(row)
            for delay in (0, 1, 2):
                if delay:
                    sleep(delay)
                state, error = smtp_send(self.protocols, account, recipients, raw)
                if state != "failed" or error != "connection_failed":
                    break
            self.smtp_state[account.id] = state
            self.store.set_delivery(row["op"], state, error=error)
        archive = None
        if state == "accepted":
            archive = "provider_managed"
            if account.sent_policy == "append":
                try:
                    with self.connection(account) as client:
                        dest = resolve_folder(client, account, "sent")
                        client.select_folder(dest, readonly=True)
                        if not client.search(["HEADER", "Message-ID", stamp]):
                            client.append(dest, raw, ("\\Seen",))
                    archive = "saved"
                except MailError:
                    archive = "unknown"
            self.store.set_delivery(row["op"], state, archive)
        return self.public_delivery(row | {"state": state, "archive": archive, "error": error})

    @staticmethod
    def public_delivery(row):
        return {"operation_id": row["op"], "message_id": row["msgid"], "state": row["state"],
                "sent_copy": row.get("archive"), "error": row.get("error"), "recipient_delivery": "unconfirmed"}

    def send_status(self, actor, account, op, reconcile=False):
        row = self.store.delivery_status(actor, account.id, op)
        result = self.public_delivery(row)
        if reconcile:
            with self.connection(account) as client:
                sent = resolve_folder(client, account, "sent")
                client.select_folder(sent, readonly=True)
                result["message_id_found_in_sent"] = bool(client.search(["HEADER", "Message-ID", row["msgid"]]))
        return result

    @staticmethod
    def reply_env(account, env, parent, all_recipients=False):
        header = parent["headers"]
        source = header.get("reply-to") or header.get("from", [])
        to = [address for _, address in address_list(source)]
        cc = []
        if all_recipients:
            used = {account.address.casefold(), *(item.casefold() for item in to)}
            for _, address in address_list(header.get("to", []) + header.get("cc", [])):
                if address.casefold() not in used:
                    cc.append(address)
                    used.add(address.casefold())
        subject = parent["subject"]
        return env.model_copy(update={"to": to, "cc": cc, "subject": subject if subject.lower().startswith("re:")
                                     else "Re: " + subject})
