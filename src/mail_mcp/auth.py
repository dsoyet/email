import asyncio
from threading import Lock
from time import monotonic

import jwt
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings

from .config import OAuth


class MailToken(AccessToken):
    login: str


def access_scopes(claims):
    grants = []
    if "scope" in claims:
        if not isinstance(claims["scope"], str):
            raise ValueError("Invalid OAuth scope")
        grants.append(set(claims["scope"].split()))
    if "scp" in claims:
        scopes = claims["scp"]
        if not isinstance(scopes, list) or not all(
            isinstance(scope, str) and scope and not any(char.isspace() for char in scope)
            for scope in scopes
        ):
            raise ValueError("Invalid OAuth scp")
        grants.append(set(scopes))
    if len(grants) == 2 and grants[0] != grants[1]:
        raise ValueError("Conflicting OAuth scopes")
    return sorted(grants[0]) if grants else []


class Verifier:
    def __init__(self, config: OAuth):
        self.config = config
        self.keys = jwt.PyJWKClient(config.jwks_url, lifespan=3600, timeout=5)
        self.lock = Lock()
        self.last_forced_refresh = float("-inf")

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            return await asyncio.to_thread(self._verify, token)
        except (jwt.PyJWTError, ValueError, TypeError, OSError):
            return None

    def _verify(self, token: str) -> AccessToken | None:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        token_type = header.get("typ")
        if (
            header.get("alg") != "RS256" or not isinstance(token_type, str)
            or token_type.lower() not in {"at+jwt", "application/at+jwt"}
            or not isinstance(kid, str) or not 0 < len(kid) <= 256
        ):
            return None
        with self.lock:
            keys = self.keys.get_signing_keys()
            key = next((key for key in keys if key.key_id == kid), None)
            if key is None and monotonic() - self.last_forced_refresh >= 30:
                self.last_forced_refresh = monotonic()
                key = next((key for key in self.keys.get_signing_keys(refresh=True) if key.key_id == kid), None)
        if key is None:
            return None
        claims = jwt.decode(
            token, key.key, algorithms=["RS256"], audience=self.config.audience,
            issuer=self.config.issuer, options={"require": ["iss", "aud", "exp", "sub", "iat"]},
        )
        client_claims = {claims.get(k) for k in ("client_id", "azp") if claims.get(k)}
        scopes = access_scopes(claims)
        if (
            client_claims != {self.config.client_id} or not claims["sub"]
            or type(claims["iat"]) is not int or type(claims["exp"]) is not int
            or claims["iat"] >= claims["exp"]
        ):
            return None
        login = claims.get("preferred_username")
        if not isinstance(login, str) or not 0 < len(login) <= 128 or not isinstance(claims["sub"], str):
            return None
        return MailToken(
            login=login,
            token=token, client_id=self.config.client_id, scopes=scopes,
            expires_at=int(claims["exp"]), subject=claims["sub"], resource=self.config.resource,
        )


def auth_settings(oauth: OAuth) -> AuthSettings:
    return AuthSettings(
        issuer_url=oauth.issuer, resource_server_url=oauth.resource, required_scopes=[oauth.access_scope],
        validate_token_resource=True,
    )
