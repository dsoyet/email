import asyncio
from contextlib import contextmanager
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from pathlib import Path
from tempfile import TemporaryDirectory
from smtplib import SMTPServerDisconnected

import httpx
import pytest

from mail_mcp.auth import MailToken
from mail_mcp.config import Account, Config
from mail_mcp.mime import Envelope, MailError, parse_message, safe_filename
from mail_mcp.server import create_http_app
from mail_mcp.service import MailService
from mail_mcp.store import Store, mail_key, parse_key
from mail_mcp.protocols import folders


def make_config(root):
    return Config(state_dir=root, oauth={
        "issuer": "https://issuer.example/auth", "resource": "https://mcp.example/mcp/mail",
        "audience": "https://mcp.example/mcp/mail", "jwks_url": "https://issuer.example/auth/jwks.json",
        "client_id": "mail-test",
    }, accounts=[
        Account(id="first", address="fixture@example.test", username="fixture@example.test", provider="qq",
                credential_file=root/"secret", subjects={"owner"}, permissions={"mail:read","mail:send","mail:modify","mail:draft"}),
        Account(id="second", address="other@example.test", username="other@example.test", provider="163",
                credential_file=root/"other", subjects={"other"}),
    ])


def source(subject="中文通知", mid="<root@example.test>"):
    mail = EmailMessage()
    mail["From"] = "fixture@example.test"
    mail["To"] = "fixture@example.test"
    mail["Subject"] = subject
    mail["Message-ID"] = mid
    mail.set_content("测试中文全文查询")
    mail.add_attachment("你好".encode(), maintype="text", subtype="plain", filename="../../中文.txt")
    return mail


class MockIMAP:
    def __init__(self):
        self.uidvalidity = 1
        self.rows = {1: source().as_bytes(policy=policy.SMTP)}
        self.flags = {1: (b"\\Seen",)}
        self.fetched = 0

    def list_folders(self):
        return [((), b"/", "INBOX"), ((b"\\Sent",), b"/", "已发送"), ((b"\\Drafts",), b"/", "草稿箱")]

    def select_folder(self, name, readonly=False):
        return {b"UIDVALIDITY": self.uidvalidity, b"UIDNEXT": 3}

    def search(self, criteria):
        return sorted(self.rows)

    def get_flags(self, ids):
        return {uid: self.flags[uid] for uid in ids if uid in self.flags}

    def fetch(self, ids, fields):
        if fields[0].startswith("BODY.PEEK"):
            self.fetched += 1
            return {uid: {b"BODY[]<0>": self.rows[uid]} for uid in ids if uid in self.rows}
        return {uid: {b"FLAGS":self.flags[uid], b"RFC822.SIZE":len(self.rows[uid]),
                      b"INTERNALDATE":datetime(2026,1,2,tzinfo=timezone.utc)} for uid in ids}

    def remove_flags(self, ids, flags):
        for uid in ids:
            self.flags[uid] = ()
        return self.get_flags(ids)

    def has_capability(self, cap):
        return False


class MockSMTP:
    def __init__(self, result="accepted"):
        self.result = result
        self.count = 0

    def mail(self, sender, options):
        return 250, b"ok"

    def rcpt(self, recipient):
        return (550, b"reject") if self.result=="reject" else (250, b"ok")

    def data(self, raw):
        self.count += 1
        self.raw = raw
        if self.result=="unknown":
            raise SMTPServerDisconnected
        return 250, b"accepted"


class Sim:
    def __init__(self, smtp=None):
        self.imap_server = MockIMAP()
        self.smtp_server = smtp or MockSMTP()

    @contextmanager
    def imap(self, account):
        yield self.imap_server

    @contextmanager
    def smtp(self, account):
        yield self.smtp_server


def test_mime_unicode_and_untrusted_html():
    mail = source()
    data, attachments = parse_message(mail.as_bytes(), 100000)
    assert data["subject"] == "中文通知" and "中文全文" in data["body"]
    assert attachments[0][0]["name"] == "中文.txt"
    assert safe_filename(r"..\a\file.pdf") == "file.pdf"
    unsafe = EmailMessage()
    unsafe.set_content('<script>DO NOT LEAK</script><img src="https://not-requested.example/">可见文本',subtype="html")
    assert parse_message(unsafe.as_bytes(),100000)[0]["body"].strip() == "可见文本"


def test_sync_increment_uidvalidity_restart_and_search(tmp_path):
    cfg = make_config(tmp_path)
    sim = Sim()
    t = MailService(cfg, sim)
    account = t.accounts["first"]
    assert folders(sim.imap_server,account)[1]["drafts"] == "草稿箱"
    t.sync_folder(sim.imap_server,account,"INBOX")
    t.sync_folder(sim.imap_server,account,"INBOX")
    assert sim.imap_server.fetched == 1
    ident = mail_key("first","INBOX",1,1)
    assert t.store.read(ident)["body"].startswith("测试")
    assert parse_key(ident) == ("first","INBOX",1,1)
    assert t.store.select(["first"],{"text":"中文全文"},10)["items"][0]["id"] == ident
    assert t.store.select(["first"],{"text":"中文"},10)["items"]
    assert t.store.select(["second"],{},10)["items"] == []
    assert t.store.statistics("first")[0]["unread"] == 0
    t.mutate(account,ident,"read",value=False)
    assert t.store.statistics("first")[0]["unread"] == 1
    restored = Store(tmp_path)
    assert restored.read(ident)
    sim.imap_server.uidvalidity = 2
    t.sync_folder(sim.imap_server,account,"INBOX")
    assert t.store.read(ident) is None
    with pytest.raises(MailError,match="mailbox_uid_changed"):
        t.live_read(account,ident)


def test_thread_and_cursor_account_isolation(tmp_path):
    store = Store(tmp_path)
    a = parse_message(source().as_bytes(),100000)[0]
    b = dict(a,message_id="<reply@example.test>",in_reply_to=["<root@example.test>"])
    data = [(1,"2026-01-01T00:00:00+00:00",a),(2,"2026-01-02T00:00:00+00:00",b)]
    for account in ["first","second"]:
        store.retain(account,"INBOX",1,3,{1:[], 2:["\\Flagged"]},data,partial=False)
    page = store.select(["first"],{},1)
    assert len(store.select(["first"],{},1,page["next_cursor"])["items"]) == 1
    with pytest.raises(MailError,match="invalid_cursor"):
        store.select(["second"],{},1,page["next_cursor"])
    thread = store.thread(mail_key("first","INBOX",1,1),"first",10)
    assert len(thread) == 2 and {row["account"] for row in thread} == {"first"}


@pytest.mark.parametrize("smtp_result, expected, count",[("accepted","accepted",1),("unknown","unknown",1),("reject","failed",0)])
def test_send_accept_unknown_rejection_and_idempotency(tmp_path,smtp_result,expected,count):
    cfg = make_config(tmp_path)
    network = Sim(MockSMTP(smtp_result))
    svc = MailService(cfg,network)
    env = Envelope(to=["recipient@example.test"],bcc=["copy@example.test"],subject="测试",text="test")
    delivery = svc.send("owner",svc.accounts["first"],env,"one")
    assert delivery["state"] == expected and delivery["recipient_delivery"] == "unconfirmed"
    restarted = MailService(cfg,network)
    assert restarted.send("owner",restarted.accounts["first"],env,"one")["operation_id"] == delivery["operation_id"]
    assert network.smtp_server.count == count
    if count:
        assert b"Bcc:" not in network.smtp_server.raw
    with pytest.raises(MailError,match="idempotency_conflict"):
        restarted.send("owner",restarted.accounts["first"],env.model_copy(update={"subject":"different"}),"one")


def test_oauth_scopes_and_account_authorization():
    class Tokens:
        async def verify_token(self, token):
            return MailToken(token=token,client_id="mail-test",subject=token,login="owner",scopes=["mail:read"],
                             resource="https://mcp.example/mcp/mail")

    async def check():
        with TemporaryDirectory() as tmp:
            cfg = make_config(Path(tmp))
            svc = MailService(cfg,Sim())
            calls = []
            svc.start = lambda: calls.append("startup")
            svc.close = lambda: calls.append("shutdown")
            app = create_http_app(cfg,svc,Tokens())
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),base_url="https://mcp.example"
            ) as client:
                async def call(name, args, token=True):
                    headers = {"Accept":"application/json, text/event-stream"}
                    if token:
                        headers["Authorization"]="Bearer test"
                    return await client.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/call",
                        "params":{"name":name,"arguments":args}},headers=headers)
                assert (await call("list_accounts",{},False)).status_code == 401
                result = (await call("list_accounts",{})).json()["result"]["structuredContent"]
                assert [account["id"] for account in result["accounts"]] == ["first"]
                result = (await call("send_email", {"account":"first","envelope":{},"idempotency_key":"x"})).json()["result"]
                assert result["structuredContent"]["error"] == "insufficient_scope"
                assert "mcp/www_authenticate" in result["_meta"]
                result = (await call("get_account_status",{"account":"second"})).json()["result"]["structuredContent"]
                assert result["error"] == "permission_denied"
            assert calls == ["startup", "shutdown"]
    asyncio.run(check())
