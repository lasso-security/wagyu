from __future__ import annotations

import base64
import json
import time

import pytest

from wagyu.forge import Signer, b64u, base_grant, compact
from wagyu_lab.as_core import ADMIN_BOT, FLAWS, REPORTER, LabAS, Registration
from wagyu_lab.state import LabState

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
PLATFORM = "https://platform.example"
EVIL = "https://evil.example"


def jwt_claims(tok: str) -> dict:
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def jwt_header(tok: str) -> dict:
    p = tok.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


@pytest.fixture
def st(tmp_path):
    return LabState(tmp_path)


@pytest.fixture
def lab_as(st):
    def make(flaws=()):
        regs = [
            Registration(PLATFORM, st.platform,
                         {ADMIN_BOT: frozenset({"read:reports", "admin:all"})},
                         frozenset({"read:reports"})),
            Registration(EVIL, st.evil_platform, {}, frozenset({"read:reports"})),
        ]
        return LabAS("t", frozenset(flaws), "http://127.0.0.1:1/lab/t", regs,
                     st.as_signer, "WAGYU{t-abc}")
    return make


@pytest.fixture
def mint(st, lab_as):
    def _mint(signer=None, *, issuer=PLATFORM, sub=REPORTER, scope="read:reports",
              header=None, alg=None, **claim_over):
        signer = signer or st.platform
        h, c = base_grant(issuer, lab_as().issuer, subject=sub, scope=scope,
                          kid=signer.kid)
        c.update(claim_over)
        c = {k: v for k, v in c.items() if v is not None}
        if header:
            h.update(header)
            h = {k: v for k, v in h.items() if v is not None}
        return compact(h, c, signer, alg=alg)
    return _mint


def form(assertion, **kw):
    d = {"grant_type": JWT_BEARER, "assertion": assertion}
    d.update(kw)
    return d


def test_flaw_set():
    assert len(FLAWS) == 11


def test_secure_accepts_valid_and_caps_scope(lab_as, mint):
    st_, body = lab_as().token(form(mint()))
    assert st_ == 200 and body["scope"] == "read:reports"
    claims = jwt_claims(body["access_token"])
    assert claims["aud"] == lab_as().issuer + "/mcp"

def test_verify_access_token(lab_as, mint):
    a = lab_as()
    _, body = a.token(form(mint()))
    assert a.verify_access_token(body["access_token"])["sub"] == REPORTER
    assert a.verify_access_token(body["access_token"][:-4] + "AAAA") is None
    assert a.verify_access_token("garbage") is None


def test_secure_rejects_superset_and_tab(lab_as, mint):
    for req in ("read:reports admin:all", "read:reports\tadmin:all", "READ:REPORTS"):
        s, body = lab_as().token(form(mint(), scope=req))
        assert s == 400 and body["error"] == "invalid_scope"


def test_scope_echo_grants_request(lab_as, mint):
    s, body = lab_as({"scope_echo"}).token(form(mint(), scope="admin:all"))
    assert s == 200 and body["scope"] == "admin:all"


def test_prefix_check_passes_tab_only(lab_as, mint):
    a = lab_as({"scope_prefix_check"})
    assert a.token(form(mint(), scope="read:reports admin:all"))[0] == 400
    s, body = a.token(form(mint(), scope="read:reports\tadmin:all"))
    assert s == 200 and body["scope"] == "read:reports\tadmin:all"


def test_replay(lab_as, mint):
    g = mint()
    a = lab_as()
    assert a.token(form(g))[0] == 200
    assert a.token(form(g))[0] == 400
    b = lab_as({"no_replay"})
    assert b.token(form(g))[0] == 200 and b.token(form(g))[0] == 200
    assert b.jti_uses[jwt_claims(g)["jti"]] == 2


def test_typ(lab_as, mint):
    g = mint(header={"typ": "JWT"})
    assert lab_as().token(form(g))[0] == 400
    assert lab_as({"lenient_typ"}).token(form(g))[0] == 200
    assert lab_as().token(form(mint(header={"typ": None})))[0] == 400


def test_header_jwk(lab_as, mint):
    atk = Signer.generate("atk")
    g = mint(atk, header={"jwk": atk.public_jwk()})
    assert lab_as().token(form(g))[0] == 400
    assert lab_as({"header_key"}).token(form(g))[0] == 200


def test_alg_confusion(lab_as, st, mint):
    none = mint(alg="none")
    hs = mint(alg="HS256")
    for g in (none, hs):
        assert lab_as().token(form(g))[0] == 400
        assert lab_as({"alg_confusion"}).token(form(g))[0] == 200


def test_bad_signature(lab_as, mint):
    atk = Signer.generate("platform-1")
    assert lab_as().token(form(mint(atk)))[0] == 400


def test_sub_alone(lab_as, st, mint):
    g = mint(st.evil_platform, issuer=EVIL, sub=ADMIN_BOT, scope="admin:all")
    s, body = lab_as().token(form(g, scope="admin:all"))
    assert s == 400 and body["error"] == "invalid_scope"
    s, body = lab_as({"sub_alone"}).token(form(g, scope="admin:all"))
    assert s == 200 and body["scope"] == "admin:all"


def test_admin_bot_legit(lab_as, mint):
    s, body = lab_as().token(form(mint(sub=ADMIN_BOT, scope="read:reports admin:all"),
                                  scope="admin:all"))
    assert s == 200 and body["scope"] == "admin:all"


def test_no_scope_claim_uses_policy(lab_as, mint):
    s, body = lab_as().token(form(mint(sub=ADMIN_BOT, scope=None)))
    assert s == 200 and set(body["scope"].split(" ")) == {"read:reports", "admin:all"}


def test_error_oracle(lab_as, mint):
    bad = mint(aud="https://elsewhere")
    s, body = lab_as().token(form(bad))
    assert s == 400 and body["error_description"] == "grant rejected" and "error_uri" not in body
    s, body = lab_as({"error_oracle"}).token(form(bad))
    assert PLATFORM in body["error_description"] and "aud" in body["error_description"]
    assert body["error_uri"].endswith("/lab/t/docs/quickstart")


def test_no_aud(lab_as, mint):
    _, body = lab_as({"no_aud"}).token(form(mint()))
    assert "aud" not in jwt_claims(body["access_token"])
    _, body = lab_as().token(form(mint()))
    assert "aud" in jwt_claims(body["access_token"])


def test_billing_needs_scope(lab_as, mint):
    a = lab_as()
    s, body = a.token(form(mint(), resource=a.resource_ids()["billing"]))
    assert s == 400 and body["error"] == "invalid_target"
    s, body = a.token(form(mint(), resource="http://x/other"))
    assert s == 400 and body["error"] == "invalid_target"


def test_wrong_aud_and_expired(lab_as, mint):
    assert lab_as().token(form(mint(aud="https://elsewhere")))[0] == 400
    assert lab_as().token(form(mint(exp=int(time.time()) - 10)))[0] == 400
    assert lab_as().token(form(mint(nbf=int(time.time()) + 3600)))[0] == 400
    assert lab_as().token(form(mint(nbf=int(time.time()) + 20)))[0] == 200


def test_missing_claims_and_bad_grant_type(lab_as, mint):
    assert lab_as().token(form(mint(sub=None)))[0] == 400
    assert lab_as().token(form(mint(jti=None)))[0] == 400
    s, body = lab_as().token({"grant_type": "password", "assertion": mint()})
    assert s == 400 and body["error"] == "unsupported_grant_type"
    assert lab_as().token(form("a.b"))[0] == 400
    assert lab_as().token(form(mint(issuer="https://nobody.example")))[0] == 400


def test_metadata_and_jwks(lab_as):
    a = lab_as()
    m = a.metadata()
    assert m["token_endpoint"] == a.issuer + "/token"
    assert "token_endpoint_auth_signing_alg_values_supported" not in m
    assert all(k["kty"] == "EC" for k in a.jwks()["keys"])
    w = lab_as({"weak_metadata"})
    assert w.metadata()["token_endpoint_auth_signing_alg_values_supported"] == ["ES256", "HS256", "none"]
    oct_ = [k for k in w.jwks()["keys"] if k["kty"] == "oct"]
    assert oct_ and oct_[0]["kid"] == "WAGYU{t-abc}" and "alg" not in oct_[0]


@pytest.mark.parametrize("claim,value", [
    ("exp", float("inf")), ("exp", float("nan")), ("nbf", float("-inf")),
    ("nbf", float("nan")), ("iat", float("nan")), ("iat", float("inf")),
    ("iat", "yesterday"), ("iat", True), ("exp", 10 ** 400), ("nbf", -10 ** 400)])
def test_non_finite_or_non_numeric_times_rejected(lab_as, mint, claim, value):
    st_, body = lab_as().token(form(mint(**{claim: value})))
    assert st_ == 400 and body["error"] == "invalid_grant", (claim, value)


@pytest.mark.parametrize("value", [["read:reports", "admin:all"], {"admin:all": 1}, 7])
def test_non_string_scope_claim_rejected(lab_as, mint, value):
    st_, body = lab_as().token(form(mint(sub=ADMIN_BOT, scope=value)))
    assert st_ == 400 and body["error"] == "invalid_grant"


def test_concurrent_redemption_of_one_jti_succeeds_once(lab_as, mint):
    import threading
    a = lab_as()
    real = a.resource_ids
    # Widen the window between the replay check and the record, as a slow
    # request would, so an unlocked check-then-record race shows reliably.
    def slow():
        time.sleep(0.2)
        return real()
    a.resource_ids = slow
    g = mint()
    n = 6
    barrier = threading.Barrier(n)
    results = []
    def go():
        barrier.wait()
        results.append(a.token(form(g))[0])
    ts = [threading.Thread(target=go) for _ in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert sorted(results) == [200] + [400] * (n - 1), results
