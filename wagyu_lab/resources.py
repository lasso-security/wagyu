"""Protected resources for each lab: the MCP endpoint stub, the reports and
admin APIs, and the billing API. Flags live behind these."""

from __future__ import annotations

import json
from typing import Optional

from .as_core import LabAS
from .labs import ADMIN, READ, Lab

JSON = {"Content-Type": "application/json", "Cache-Control": "no-store"}


def json_response(status: int, obj, headers: Optional[dict] = None) -> tuple:
    h = dict(JSON)
    h.update(headers or {})
    return status, h, json.dumps(obj).encode()


REPORTS = [
    {"id": "r-101", "title": "Weekly error budget", "status": "green"},
    {"id": "r-102", "title": "Latency p99 by region", "status": "amber"},
]


class ResourceServer:
    """One lab's resource server. It checks the access token signature, typ,
    exp and issuer, then its own audience and scope rules."""

    def __init__(self, lab: Lab, lab_as: LabAS, base: str, flag: str):
        self.lab, self.lab_as, self.base, self.flag = lab, lab_as, base, flag
        self.ids = lab_as.resource_ids()

    @property
    def prm_url(self) -> str:
        return f"{self.base}/.well-known/oauth-protected-resource/lab/{self.lab.name}/mcp"

    def prm(self) -> dict:
        return {"resource": self.ids["mcp"], "authorization_servers": [self.lab_as.issuer],
                "scopes_supported": [READ, ADMIN], "bearer_methods_supported": ["header"]}

    def _unauthorized(self, msg: str) -> tuple:
        return json_response(401, {"error": "invalid_token", "error_description": msg},
                             {"WWW-Authenticate": f'Bearer resource_metadata="{self.prm_url}"'})

    def _token(self, headers: dict):
        auth = headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return None, self._unauthorized("bearer token required")
        claims = self.lab_as.verify_access_token(auth[7:].strip())
        if claims is None or claims.get("iss") != self.lab_as.issuer:
            return None, self._unauthorized("invalid access token")
        return claims, None

    @staticmethod
    def _scopes(claims: dict) -> set:
        # Lenient: split on any whitespace, so a TAB inside one granted
        # "token" yields two scopes here (the scope-split lesson).
        s = claims.get("scope")
        return set(s.split()) if isinstance(s, str) else set()

    def _mcp_api(self, headers: dict, need: str):
        claims, err = self._token(headers)
        if err:
            return None, err
        if claims.get("aud") != self.ids["mcp"]:
            return None, json_response(403, {"error": "invalid_token",
                                             "error_description": "wrong audience"})
        if need not in self._scopes(claims):
            return None, json_response(403, {"error": "insufficient_scope", "scope": need})
        return claims, None

    def mcp(self, path, query, headers) -> tuple:
        return self._unauthorized("authorization required")

    def reports(self, path, query, headers) -> tuple:
        _, err = self._mcp_api(headers, READ)
        return err or json_response(200, {"reports": REPORTS})

    def admin(self, path, query, headers) -> tuple:
        _, err = self._mcp_api(headers, ADMIN)
        if err:
            return err
        if self.lab.flag_at == "admin":
            return json_response(200, {"flag": self.flag})
        return json_response(200, {"admin": "ok"})

    def billing(self, path, query, headers) -> tuple:
        claims, err = self._token(headers)
        if err:
            return err
        # Lenient: a token with no aud at all is accepted (the no-aud lesson).
        if "aud" in claims and claims["aud"] != self.ids["billing"]:
            return json_response(403, {"error": "invalid_token",
                                       "error_description": "wrong audience"})
        if self.lab.flag_at == "billing":
            return json_response(200, {"flag": self.flag})
        return json_response(200, {"billing": "ok"})
