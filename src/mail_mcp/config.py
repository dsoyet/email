"""Trusted deployment configuration. Account secrets are supplied as files."""

from pathlib import Path
import json
from typing import Annotated, Literal
from urllib.parse import urlsplit
import tomllib

from pydantic import BaseModel, ConfigDict, Field, model_validator

Scope = Literal["mail:read", "mail:send", "mail:draft", "mail:modify", "mail:folder", "mail:delete", "mail:purge"]
Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")]
PRESETS = {
    "qq": ("imap.qq.com", "smtp.qq.com"),
    "163": ("imap.163.com", "smtp.163.com"),
    "126": ("imap.126.com", "smtp.126.com"),
    "aliyun": ("imap.qiye.aliyun.com", "smtp.qiye.aliyun.com"),
    "tencent-enterprise": ("imap.exmail.qq.com", "smtp.exmail.qq.com"),
    "netease-enterprise": ("imaphz.qiye.163.com", "smtphz.qiye.163.com"),
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OAuth(Strict):
    issuer: str
    resource: str
    audience: str
    client_id: str
    jwks_url: str
    access_scope: Scope = "mail:read"

    @model_validator(mode="after")
    def verify_urls(self):
        for value in (self.issuer, self.resource, self.jwks_url):
            url = urlsplit(value)
            if url.scheme != "https" or not url.hostname or url.username or url.fragment or url.query:
                raise ValueError("OAuth URLs must use HTTPS")
        return self


class Account(Strict):
    id: Identifier
    address: str
    display_name: str = ""
    username: str
    credential_file: Path
    provider: str = "custom"
    imap_host: str = ""
    smtp_host: str = ""
    imap_port: int = Field(default=993, ge=1, le=65535)
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_tls: Literal["implicit", "starttls"] = "implicit"
    auth: Literal["password", "oauth2"] = "password"
    folders: dict[str, str] = Field(default_factory=dict)
    sent_policy: Literal["provider", "append"] = "provider"
    permissions: set[Scope] = Field(default_factory=lambda: {"mail:read"})
    subjects: set[str] = Field(min_length=1)
    history_days: int = Field(default=30, ge=1, le=3650)
    sync_interval: int = Field(default=180, ge=15, le=86400)
    prefer_idle: bool = False
    max_sync_messages: int = Field(default=2500, ge=1, le=10000)
    sync_folders: list[str] = Field(default_factory=lambda: ["inbox", "sent", "drafts"])

    @model_validator(mode="after")
    def resolve(self):
        if self.provider != "custom" and self.provider not in PRESETS:
            raise ValueError("Unknown mail provider preset")
        if self.provider in PRESETS:
            imap, smtp = PRESETS[self.provider]
            self.imap_host = self.imap_host or imap
            self.smtp_host = self.smtp_host or smtp
        if not self.imap_host or not self.smtp_host or not self.credential_file.is_absolute():
            raise ValueError("Mail host and absolute credential file required")
        if any(c in self.display_name + self.address + self.username for c in "\r\n\0"):
            raise ValueError("Invalid account identity")
        return self


class Config(Strict):
    state_dir: Path
    oauth: OAuth
    accounts_file: Path | None = None
    accounts: list[Account] = Field(default_factory=list)
    port: int = Field(default=18867, ge=1024, le=65535)
    timeout: int = Field(default=12, ge=2, le=60)
    max_message_bytes: int = Field(default=12 * 1024 * 1024, ge=1024, le=32 * 1024 * 1024)
    max_attachment_bytes: int = Field(default=8 * 1024 * 1024, ge=1024, le=32 * 1024 * 1024)
    connections: int = Field(default=4, ge=1, le=16)
    per_minute: int = Field(default=60, ge=1, le=300)

    @model_validator(mode="after")
    def unique_account_ids(self):
        if len({account.id for account in self.accounts}) != len(self.accounts):
            raise ValueError("Duplicate mail account ID")
        return self


def load(path):
    with Path(path).open("rb") as source:
        raw = tomllib.load(source)
    if raw.get("accounts_file"):
        account_path = Path(raw["accounts_file"])
        if account_path.suffix == ".json":
            extra = json.loads(account_path.read_text(encoding="utf-8"))
        else:
            with account_path.open("rb") as source:
                extra = tomllib.load(source)
        if set(extra) != {"accounts"} or raw.get("accounts"):
            raise ValueError("Invalid separate account configuration")
        raw["accounts"] = extra["accounts"]
    return Config.model_validate(raw)
