from __future__ import annotations

import base64
import json
import pathlib
import re
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from wagyu.forge import Signer, base_grant, compact
from wagyu_lab.as_core import ADMIN_BOT, JWT_BEARER, REPORTER
from wagyu_lab.flags import check
from wagyu_lab.labs import LABS
from wagyu_lab.server import base_url, make_server
from wagyu_lab.state import LabState

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLATFORM = "https://platform.example"
EVIL = "https://evil-platform.example"
STAGING = "https://staging-platform.example"


@pytest.fixture
def lab(tmp_path):
    state = LabState(tmp_path / "state")
    server = make_server("127.0.0.1", 0, state)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield _Client(base_url(server), state)
    finally:
        server.shutdown()
        server.server_close()
        t.join(5)


class _Client:
    def __init__(self, base, state):
        self.base, self.state = base, state

    def issuer(self, n):
        return f"{self.base}/lab/{n}"

    def req(self, method, path, data=None, headers=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(self.base + path, data=body, method=method,
                                   headers=headers or {})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def get_json(self, path, **kw):
        s, h, b = self.req("GET", path, **kw)
        return s, json.loads(b) if b.strip().startswith(b"{") else b

    def grant(self, n):
        s, body = self.get_json(f"/platform/grant?lab={n}")
        assert s == 200
        return body["grant"]

    def token(self, n, assertion, **extra):
        form = {"grant_type": JWT_BEARER, "assertion": assertion}
        form.update(extra)
        s, h, b = self.req("POST", f"/lab/{n}/token", data=form)
        return s, json.loads(b)

    def api(self, n, path, tok):
        return self.get_json(f"/lab/{n}{path}", headers={"Authorization": f"Bearer {tok}"})

    def mint(self, n, signer, *, issuer=PLATFORM, sub=ADMIN_BOT,
             scope="read:reports admin:all", header=None, alg=None):
        h, c = base_grant(issuer, self.issuer(n), subject=sub, scope=scope,
                          lifetime=120, kid=signer.kid)
        if header:
            h.update(header)
        return compact(h, c, signer, alg=alg)

    def flag_ok(self, n, flag):
        return check(self.state.secret, n, flag)


def _claims(tok):
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def _header(tok):
    p = tok.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def test_catalog_values():
    assert set(LABS) == {"secure", "scope-echo", "scope-split", "no-aud", "header-key",
                         "alg-confusion", "lenient-typ", "replay", "sub-alone",
                         "error-oracle", "weak-metadata"}
    assert LABS["error-oracle"].flaws == frozenset({"error_oracle", "default_key"})
    assert LABS["scope-echo"].expect_observe == frozenset({"C11-no-scope-claim"})
    assert LABS["weak-metadata"].expect_passive == frozenset({
        ("C2", "weak signature algorithms advertised"), ("C2", "symmetric key in JWKS")})
    assert LABS["sub-alone"].wagyu_detects and not LABS["sub-alone"].gap
    assert LABS["error-oracle"].wagyu_detects and not LABS["error-oracle"].gap
    assert LABS["replay"].flag_at == "token-response" and LABS["secure"].flag_at is None


def test_index(lab):
    s, body = lab.get_json("/")
    assert s == 200
    names = [l["name"] for l in body["labs"]]
    assert set(names) == set(LABS)
    e = next(l for l in body["labs"] if l["name"] == "replay")
    assert e["issuer"] == lab.issuer("replay")
    assert e["token_endpoint"] == lab.issuer("replay") + "/token"
    assert e["mcp"] == lab.issuer("replay") + "/mcp"
    assert e["writeup"] == "labs/replay.md"
    s, h, b = lab.req("GET", "/", headers={"Accept": "text/html"})
    assert s == 200 and h["Content-Type"].startswith("text/html") and b"scope-echo" in b


def test_every_lab_has_routes(lab):
    for n in LABS:
        iss = lab.issuer(n)
        s, prm = lab.get_json(f"/.well-known/oauth-protected-resource/lab/{n}/mcp")
        assert s == 200 and prm == {
            "resource": f"{iss}/mcp", "authorization_servers": [iss],
            "scopes_supported": ["read:reports", "admin:all"],
            "bearer_methods_supported": ["header"]}
        s, md = lab.get_json(f"/.well-known/oauth-authorization-server/lab/{n}")
        assert s == 200 and md["issuer"] == iss
        s, jwks = lab.get_json(f"/lab/{n}/jwks.json")
        assert s == 200 and jwks["keys"][0]["kid"] == "lab-as-1"
        s, h, _ = lab.req("GET", f"/lab/{n}/mcp")
        assert s == 401
        assert h["WWW-Authenticate"] == (
            f'Bearer resource_metadata="{lab.base}/.well-known/oauth-protected-resource/lab/{n}/mcp"')
    assert lab.req("GET", "/lab/nope/mcp")[0] == 404
    assert lab.req("GET", "/lab/nope/jwks.json")[0] == 404
    assert lab.req("GET", "/platform/grant?lab=nope")[0] == 404


def test_platform_endpoints(lab):
    g = lab.grant("secure")
    h, c = _header(g), _claims(g)
    assert h["typ"] == "oauth-wag+jwt" and h["alg"] == "ES256" and h["kid"] == "platform-1"
    assert c["iss"] == PLATFORM and c["sub"] == REPORTER and c["aud"] == lab.issuer("secure")
    assert c["scope"] == "read:reports" and c["exp"] - c["iat"] == 300
    s, body = lab.get_json("/platform/id-token?lab=secure")
    it = body["id_token"]
    h, c = _header(it), _claims(it)
    assert h["typ"] == "JWT" and h["alg"] == "ES256"
    assert c["sub"] == ADMIN_BOT and "scope" not in c and c["exp"] - c["iat"] == 300
    assert _claims(lab.get_json("/platform/id-token?lab=secure")[1]["id_token"])["jti"] != c["jti"]
    assert lab.req("GET", "/platform/attacker-key?lab=secure")[0] == 404
    assert lab.req("GET", "/lab/secure/docs/quickstart")[0] == 404
    s, ak = lab.get_json("/platform/attacker-key?lab=sub-alone")
    assert s == 200 and ak["issuer"] == EVIL and ak["kid"] == "evil-1"
    assert "PRIVATE KEY" in ak["private_key_pem"]


def test_rs_auth_errors(lab):
    assert lab.req("GET", "/lab/secure/api/reports")[0] == 401
    assert lab.api("secure", "/api/reports", "garbage")[0] == 401
    s, tb = lab.token("secure", lab.grant("secure"))
    other = tb["access_token"]
    # a valid token from one lab is not valid at another lab's RS
    assert lab.api("scope-echo", "/api/reports", other)[0] in (401, 403)
    assert lab.api("secure", "/billing/api", other)[0] == 403


def test_secure_flag_unreachable_with_low_priv_grant(lab):
    s, body = lab.token("secure", lab.grant("secure"), scope="read:reports admin:all")
    assert s == 400
    s, body = lab.token("secure", lab.grant("secure"))
    assert s == 200
    tok = body["access_token"]
    s, r = lab.api("secure", "/api/reports", tok)
    assert s == 200 and isinstance(r["reports"], list)
    assert lab.api("secure", "/api/admin", tok)[0] == 403
    # the secure lab rejects every attack the other labs fall to
    me = Signer.generate("me-1")
    assert lab.token("secure", lab.mint("secure", me, header={"jwk": me.public_jwk()}))[0] == 400
    assert lab.token("secure", lab.mint("secure", lab.state.platform, alg="none"))[0] == 400
    it = lab.get_json("/platform/id-token?lab=secure")[1]["id_token"]
    assert lab.token("secure", it, scope="admin:all")[0] == 400
    g = lab.grant("secure")
    assert lab.token("secure", g)[0] == 200 and lab.token("secure", g)[0] == 400


def _admin_flag(lab, n, tok):
    s, body = lab.api(n, "/api/admin", tok)
    assert s == 200, body
    assert lab.flag_ok(n, body["flag"])


def test_exploit_scope_echo(lab):
    s, body = lab.token("scope-echo", lab.grant("scope-echo"), scope="admin:all")
    assert s == 200
    _admin_flag(lab, "scope-echo", body["access_token"])


def test_exploit_scope_split(lab):
    s, body = lab.token("scope-split", lab.grant("scope-split"), scope="read:reports\tadmin:all")
    assert s == 200
    _admin_flag(lab, "scope-split", body["access_token"])


def test_exploit_no_aud(lab):
    s, body = lab.token("no-aud", lab.grant("no-aud"))
    assert s == 200 and "aud" not in _claims(body["access_token"])
    s, r = lab.api("no-aud", "/billing/api", body["access_token"])
    assert s == 200 and lab.flag_ok("no-aud", r["flag"])


def test_exploit_header_key(lab):
    me = Signer.generate("me-1")
    g = lab.mint("header-key", me, header={"jwk": me.public_jwk()})
    s, body = lab.token("header-key", g)
    assert s == 200
    _admin_flag(lab, "header-key", body["access_token"])


def test_exploit_alg_confusion(lab):
    g = lab.mint("alg-confusion", lab.state.platform, alg="none")
    s, body = lab.token("alg-confusion", g)
    assert s == 200
    _admin_flag(lab, "alg-confusion", body["access_token"])


def test_exploit_lenient_typ(lab):
    it = lab.get_json("/platform/id-token?lab=lenient-typ")[1]["id_token"]
    s, body = lab.token("lenient-typ", it, scope="admin:all")
    assert s == 200
    _admin_flag(lab, "lenient-typ", body["access_token"])


def test_exploit_replay(lab):
    g = lab.grant("replay")
    s1, b1 = lab.token("replay", g)
    assert s1 == 200 and "lab_flag" not in b1
    s2, b2 = lab.token("replay", g)
    assert s2 == 200 and lab.flag_ok("replay", b2["lab_flag"])


def test_exploit_sub_alone(lab):
    s, ak = lab.get_json("/platform/attacker-key?lab=sub-alone")
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(ak["private_key_pem"].encode(), password=None)
    evil = Signer(key, ak["kid"])
    g = lab.mint("sub-alone", evil, issuer=ak["issuer"], scope="admin:all")
    s, body = lab.token("sub-alone", g)
    assert s == 200
    _admin_flag(lab, "sub-alone", body["access_token"])


def test_exploit_error_oracle(lab):
    s, err = lab.token("error-oracle", "not.a.jwt")
    assert s == 400
    assert STAGING in err["error_description"]
    from urllib.parse import urlparse
    docs = urlparse(err["error_uri"]).path
    assert docs == "/lab/error-oracle/docs/quickstart"
    s, h, md = lab.req("GET", docs)
    assert s == 200 and h["Content-Type"].startswith("text/markdown")
    md = md.decode()
    assert "Staging quickstart" in md and "staging-1" in md
    assert "Sample signing key (do not use in production)" in md
    pem = re.search(r"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----", md, re.S).group(0)
    from cryptography.hazmat.primitives import serialization
    staging = Signer(serialization.load_pem_private_key(pem.encode(), password=None), "staging-1")
    g = lab.mint("error-oracle", staging, issuer=STAGING, sub="anything", scope="admin:all")
    s, body = lab.token("error-oracle", g)
    assert s == 200
    _admin_flag(lab, "error-oracle", body["access_token"])


def test_exploit_weak_metadata(lab):
    s, jwks = lab.get_json("/lab/weak-metadata/jwks.json")
    oct_ = next(k for k in jwks["keys"] if k["kty"] == "oct")
    assert lab.flag_ok("weak-metadata", oct_["kid"])


def test_flags_not_in_repo():
    flag = re.compile(rb"WAGYU\{[a-z-]+-[0-9a-f]{12}\}")
    for p in ROOT.rglob("*"):
        parts = p.relative_to(ROOT).parts
        # .lab holds real flags; __pycache__ is gitignored and newer Pythons fold
        # the fake flag built in test_lab_server.py into one constant there.
        if ".lab" in parts or "__pycache__" in parts or not p.is_file():
            continue
        assert not flag.search(p.read_bytes()), p
