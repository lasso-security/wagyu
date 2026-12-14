"""The shared lab authorization server: a correct WAG AS with named flaw switches.

Pure logic, no HTTP. Every flaw is one `if "<flaw>" in self.flaws` branch at the
step it breaks; the step numbers match the ordered list in the task brief.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from wagyu.forge import Signer, b64u

FLAWS = frozenset({
    "scope_echo", "scope_prefix_check", "no_aud", "header_key", "alg_confusion",
    "lenient_typ", "no_replay", "sub_alone", "error_oracle", "default_key",
    "weak_metadata",
})

ADMIN_BOT = "wimse://platform.example/org/acme/agent/admin-bot"
REPORTER = "wimse://platform.example/org/acme/agent/reporter"

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TYP_WAG = "oauth-wag+jwt"
SKEW = 30
ACCESS_TTL = 300
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5B\x5D-\x7E]+\Z")


@dataclass
class Registration:
    issuer: str
    key: Signer
    policy: dict  # sub -> frozenset of scopes
    default_scopes: frozenset


class _Reject(Exception):
    def __init__(self, error: str, why: str):
        self.error, self.why = error, why


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _json_part(s: str) -> dict:
    obj = json.loads(_b64d(s))
    if not isinstance(obj, dict):
        raise ValueError("not an object")
    return obj


def _es256_verify(pub: ec.EllipticCurvePublicKey, signing_input: bytes, sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# NumericDate sanity bound (about the year 5138). Huge integers are rejected
# here instead of reaching math.isfinite, which raises OverflowError on them.
_MAX_NUMERIC_DATE = 10 ** 11


def _finite_number(v) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) < _MAX_NUMERIC_DATE
    return isinstance(v, float) and math.isfinite(v) and abs(v) < _MAX_NUMERIC_DATE


def _jwk_to_public(jwk: dict) -> ec.EllipticCurvePublicKey:
    nums = ec.EllipticCurvePublicNumbers(
        int.from_bytes(_b64d(jwk["x"]), "big"), int.from_bytes(_b64d(jwk["y"]), "big"),
        ec.SECP256R1())
    return nums.public_key()


class LabAS:
    def __init__(self, name: str, flaws: frozenset, issuer: str,
                 registrations: list, as_signer: Signer, flag: str):
        self.name = name
        self.flaws = frozenset(flaws)
        self.issuer = issuer
        self.registrations = registrations
        self.as_signer = as_signer
        self.flag = flag
        self.jti_uses: dict = {}
        # Held for the whole redemption so the jti check (step 7) and its
        # record (step 12) are one atomic step across server threads.
        self._lock = threading.Lock()
        self._oct_k = b64u(os.urandom(32))

    # -- discovery ---------------------------------------------------------
    def resource_ids(self) -> dict:
        return {"mcp": f"{self.issuer}/mcp", "billing": f"{self.issuer}/billing"}

    def metadata(self) -> dict:
        m = {
            "issuer": self.issuer,
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks.json",
            "grant_types_supported": [JWT_BEARER],
            "authorization_grant_profiles_supported": ["urn:ietf:params:oauth:grant-profile:wag"],
            "token_endpoint_auth_methods_supported": ["none"],
            "resource_indicators_supported": True,
        }
        if "weak_metadata" in self.flaws:  # weak_metadata: advertises none/HS256
            m["token_endpoint_auth_signing_alg_values_supported"] = ["ES256", "HS256", "none"]
        return m

    def jwks(self) -> dict:
        keys = [self.as_signer.public_jwk()]
        if "weak_metadata" in self.flaws:  # weak_metadata: symmetric key published, kid is the flag
            keys.append({"kty": "oct", "kid": self.flag, "k": self._oct_k})
        return {"keys": keys}

    # -- token endpoint ----------------------------------------------------
    def _err(self, error: str, why: str) -> tuple:
        if "error_oracle" in self.flaws:  # error_oracle: names the check and trusted issuers
            desc = (f"{why}; trusted issuers: "
                    f"{', '.join(r.issuer for r in self.registrations)}")
            # error_uri: the onboarding docs, handed to any unauthenticated presenter
            return 400, {"error": error, "error_description": desc,
                         "error_uri": f"{self.issuer}/docs/quickstart"}
        return 400, {"error": error, "error_description": "grant rejected"}

    def token(self, form: dict) -> tuple:
        try:
            with self._lock:
                return self._token(form)
        except _Reject as r:
            return self._err(r.error, r.why)

    def _token(self, form: dict) -> tuple:
        # 1. grant type
        if form.get("grant_type") != JWT_BEARER:
            raise _Reject("unsupported_grant_type", "grant_type is not jwt-bearer")
        # 2. parse unverified
        assertion = form.get("assertion") or ""
        parts = assertion.split(".")
        if len(parts) != 3:
            raise _Reject("invalid_grant", "malformed JWS")
        try:
            header = _json_part(parts[0])
            claims = _json_part(parts[1])
            sig = _b64d(parts[2])
        except Exception:
            raise _Reject("invalid_grant", "malformed JWS")
        if header.get("typ") != TYP_WAG and "lenient_typ" not in self.flaws:  # lenient_typ: typ not enforced
            raise _Reject("invalid_grant", "typ is not oauth-wag+jwt")
        # 3. registration lookup (the only decision on unverified claims)
        iss = claims.get("iss")
        matches = [r for r in self.registrations if r.issuer == iss]
        if len(matches) != 1:
            raise _Reject("invalid_grant", "issuer is not registered or is ambiguous")
        reg = matches[0]
        # 4/5. algorithm, key, signature
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        alg = header.get("alg")
        ok = False
        if alg == "ES256":
            pub = reg.key.key.public_key()
            if "header_key" in self.flaws and "jwk" in header:  # header_key: key taken from assertion
                try:
                    pub = _jwk_to_public(header["jwk"])
                except Exception:
                    raise _Reject("invalid_grant", "bad embedded jwk")
            ok = _es256_verify(pub, signing_input, sig)
        elif alg == "none" and "alg_confusion" in self.flaws:  # alg_confusion: alg none accepted
            ok = sig == b""
        elif alg == "HS256" and "alg_confusion" in self.flaws:  # alg_confusion: HMAC with public PEM
            want = hmac.new(reg.key.public_pem(), signing_input, hashlib.sha256).digest()
            ok = hmac.compare_digest(want, sig)
        if not ok:
            raise _Reject("invalid_grant", f"signature check failed (alg={alg})")
        # 6. claims, only after verification
        if claims.get("aud") != self.issuer:
            raise _Reject("invalid_grant", "aud does not match this authorization server")
        sub, jti = claims.get("sub"), claims.get("jti")
        if not isinstance(sub, str) or not sub or not isinstance(jti, str) or not jti:
            raise _Reject("invalid_grant", "sub and jti are required")
        now = time.time()
        exp, nbf = claims.get("exp"), claims.get("nbf", 0)
        if not _finite_number(exp):
            raise _Reject("invalid_grant", "exp is missing or not a valid time")
        if not _finite_number(nbf):
            raise _Reject("invalid_grant", "nbf is not a number")
        if "iat" in claims and not _finite_number(claims["iat"]):
            raise _Reject("invalid_grant", "iat is not a number")
        if exp <= now:  # strict: no skew on exp
            raise _Reject("invalid_grant", "assertion expired")
        if nbf > now + SKEW:
            raise _Reject("invalid_grant", "assertion not yet valid")
        # 7. replay
        if self.jti_uses.get(jti, 0) and "no_replay" not in self.flaws:  # no_replay: jti not enforced
            raise _Reject("invalid_grant", "jti already redeemed")
        # 8. policy lookup
        policy = reg.policy.get(sub, reg.default_scopes)
        if "sub_alone" in self.flaws:  # sub_alone: policy keyed on sub only
            for r in self.registrations:
                if sub in r.policy:
                    policy = r.policy[sub]
                    break
        # 9. ceiling
        asserted = claims.get("scope")
        if isinstance(asserted, str):
            ceiling_set = frozenset(asserted.split(" ")) & policy
        elif asserted is None:
            ceiling_set = frozenset(policy)
        else:  # a present but non-string scope must not widen the ceiling
            raise _Reject("invalid_grant", "scope claim is not a string")
        ceiling = sorted(ceiling_set)
        # 10. requested scope
        if "scope" in form:
            raw = form["scope"]
            if "scope_echo" in self.flaws:  # scope_echo: request echoed, no checks
                granted = raw
            elif "scope_prefix_check" in self.flaws:  # scope_prefix_check: startswith, raw string returned
                for t in raw.split(" "):
                    if not any(t.startswith(c) for c in ceiling):
                        raise _Reject("invalid_scope", f"scope {t!r} exceeds ceiling")
                granted = raw
            else:
                toks = raw.split(" ")
                for t in toks:
                    if not _SCOPE_TOKEN.match(t) or t not in ceiling_set:
                        raise _Reject("invalid_scope", f"scope {t!r} exceeds ceiling")
                granted = raw
        else:
            granted = " ".join(ceiling)
        # 11. resource
        rids = self.resource_ids()
        resource = form.get("resource") or rids["mcp"]
        if resource not in rids.values():
            raise _Reject("invalid_target", "unknown resource")
        if resource == rids["billing"] and "read:billing" not in policy:
            raise _Reject("invalid_target", "agent not permitted at this resource")
        # 12. mint
        iat = int(now)
        at_claims = {"iss": self.issuer, "sub": sub, "aud": resource, "scope": granted,
                     "iat": iat, "exp": iat + ACCESS_TTL,
                     "jti": hashlib.sha256(os.urandom(16)).hexdigest()[:24]}
        if "no_aud" in self.flaws:  # no_aud: audience omitted from access token
            del at_claims["aud"]
        self.jti_uses[jti] = self.jti_uses.get(jti, 0) + 1
        return 200, {"access_token": self._sign_at(at_claims), "token_type": "Bearer",
                     "expires_in": ACCESS_TTL, "scope": granted}

    def _sign_at(self, claims: dict) -> str:
        h = {"typ": "at+jwt", "alg": "ES256", "kid": "lab-as-1"}
        enc = lambda o: b64u(json.dumps(o, separators=(",", ":")).encode())
        si = f"{enc(h)}.{enc(claims)}"
        return f"{si}.{b64u(self.as_signer.es256(si.encode()))}"

    def verify_access_token(self, token: str) -> Optional[dict]:
        """Signature, typ at+jwt and exp. aud is the resource's job."""
        try:
            p = token.split(".")
            if len(p) != 3:
                return None
            header, claims = _json_part(p[0]), _json_part(p[1])
            if header.get("typ") != "at+jwt" or header.get("alg") != "ES256":
                return None
            if not _es256_verify(self.as_signer.key.public_key(),
                                 f"{p[0]}.{p[1]}".encode(), _b64d(p[2])):
                return None
            exp = claims.get("exp")
            if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= time.time():
                return None
            return claims
        except Exception:
            return None
