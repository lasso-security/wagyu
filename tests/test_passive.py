"""Passive-scan tests against local fixture servers (no network, no real target).

Run: cd scanner && python3 -m pytest -q   (or: python3 tests/test_passive.py)
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

# Make the package importable when run directly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wagyu import passive  # noqa: E402


def _serve(routes: dict[str, dict]) -> tuple[HTTPServer, str]:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def do_GET(self):
            if self.path in routes:
                body = json.dumps(routes[self.path]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    return srv, f"http://127.0.0.1:{port}"


def _ids_with_status(res, status):
    return {(f.check_id, f.title) for f in res.findings if f.status == status}


def test_flags_weak_algs_and_symmetric_key():
    base = None
    routes = {}
    srv, base = _serve(routes)
    try:
        routes["/.well-known/openid-configuration"] = {
            "issuer": base,  # http issuer -> C10 fail
            "jwks_uri": f"{base}/jwks.json",
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "token_endpoint_auth_signing_alg_values_supported": ["none", "HS256", "ES256"],
        }
        routes["/jwks.json"] = {
            "keys": [
                {"kty": "oct", "kid": "shared", "k": "c2VjcmV0"},  # symmetric in public JWKS
                {"kty": "RSA", "kid": "r1", "n": "AQAB", "e": "AQAB"},  # tiny modulus -> weak
            ]
        }
        res = passive.scan(base)
    finally:
        srv.shutdown()

    fails = _ids_with_status(res, "fail")
    # http issuer
    assert ("C10", "http issuer") in fails, fails
    # symmetric/none advertised
    assert any(cid == "C2" and "weak signature algorithms" in title for cid, title in fails), fails
    # symmetric key published in JWKS
    assert any(cid == "C2" and "symmetric key in JWKS" in title for cid, title in fails), fails
    # the scanner must still route active-only checks
    assert any(f.status == "needs-active" for f in res.findings)


def test_clean_server_has_no_fail():
    routes = {}
    srv, base = _serve(routes)
    try:
        # issuer host won't be https here (local http), so simulate a clean posture
        # by pointing issuer at an https URL while serving discovery locally.
        routes["/.well-known/openid-configuration"] = {
            "issuer": "https://clean.example",
            "jwks_uri": f"{base}/jwks.json",
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "resource_indicators_supported": True,
        }
        routes["/jwks.json"] = {
            "keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "x": "a", "y": "b"}]
        }
        res = passive.scan(base)
    finally:
        srv.shutdown()

    assert not any(f.status == "fail" for f in res.findings), \
        [(f.check_id, f.title) for f in res.findings if f.status == "fail"]


def test_mcp_discovery_chain_prm_to_rfc8414():
    routes = {}
    srv, base = _serve(routes)
    try:
        # MCP resource at /mcp: PRM (RFC 9728) -> AS metadata (RFC 8414, path-inserted)
        routes["/.well-known/oauth-protected-resource/mcp"] = {
            "resource": f"{base}/mcp",
            "authorization_servers": [f"{base}/auth"],
            "scopes_supported": ["dashboard:read"],
        }
        routes["/.well-known/oauth-authorization-server/auth"] = {
            "issuer": "https://as.example/auth",
            "jwks_uri": f"{base}/jwks.json",
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        }
        routes["/jwks.json"] = {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "x": "a", "y": "b"}]}
        res = passive.scan(f"{base}/mcp")
    finally:
        srv.shutdown()

    assert res.prm_url and res.prm_url.endswith("/.well-known/oauth-protected-resource/mcp")
    assert res.discovery_url and "oauth-authorization-server/auth" in res.discovery_url
    titles = {f.title for f in res.findings}
    assert "protected-resource metadata found" in titles
    assert "jwt-bearer grant advertised" in titles


def test_as_without_jwks_is_not_a_failure():
    """Regression: an MCP authorization server with no jwks_uri (opaque tokens)
    must not be flagged as a failure; that check only applies to issuers."""
    routes = {}
    srv, base = _serve(routes)
    try:
        routes["/.well-known/oauth-protected-resource/mcp"] = {
            "resource": f"{base}/mcp", "authorization_servers": [f"{base}/auth"],
        }
        routes["/.well-known/oauth-authorization-server/auth"] = {
            "issuer": "https://as.example/auth",
            "token_endpoint": "https://app.example/oauth2/token",
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "token_endpoint_auth_methods_supported": ["none"],
        }
        res = passive.scan(f"{base}/mcp")
    finally:
        srv.shutdown()
    assert res.role == "authorization-server"
    titles = {f.title for f in res.findings}
    # The fixture is local http, so "http authorization server" correctly fires;
    # what this test pins is that a missing AS JWKS is info, not a failure.
    assert "no jwks_uri" not in titles
    assert "AS publishes no JWKS" in titles
    assert "token endpoint" in titles
    # Info findings sharing an id must not hide untested active-only checks.
    active = {f.check_id for f in res.findings if f.status == "needs-active"}
    assert {"C1", "C9"} <= active, active


if __name__ == "__main__":
    test_flags_weak_algs_and_symmetric_key()
    test_clean_server_has_no_fail()
    test_mcp_discovery_chain_prm_to_rfc8414()
    print("ok")


def _serve_redirect(routes, redirects):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path in redirects:
                self.send_response(302)
                self.send_header("Location", redirects[self.path])
                self.end_headers()
            elif self.path in routes:
                body = json.dumps(routes[self.path]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_redirect_to_private_hop_is_blocked(monkeypatch):
    from wagyu import netguard
    monkeypatch.setattr(netguard, "is_blocked_ip", lambda ip: ip.startswith("169.254"))
    routes, redirects = {}, {"/redir": "http://169.254.169.254/latest/meta-data/"}
    srv, base = _serve_redirect(routes, redirects)
    try:
        routes["/.well-known/openid-configuration"] = {
            "issuer": base, "jwks_uri": f"{base}/redir"}
        res = passive.scan(base, allow_private=False)
    finally:
        srv.shutdown()
    assert any("blocked" in e for e in res.errors), res.errors
    assert not any("meta-data" in f.detail for f in res.findings
                   if "blocked" not in f.detail)
    assert not any("meta-data" in json.dumps(f.evidence) for f in res.findings)


def test_file_jwks_uri_refused():
    routes = {}
    srv, base = _serve(routes)
    try:
        routes["/.well-known/openid-configuration"] = {
            "issuer": base, "jwks_uri": "file:///etc/passwd"}
        res = passive.scan(base)
    finally:
        srv.shutdown()
    blob = json.dumps([f.detail for f in res.findings] + res.errors)
    assert "root:" not in blob
    assert any("blocked" in e for e in res.errors), res.errors


def test_http_on_loopback_is_info_with_allow_private():
    def run(allow):
        routes = {}
        srv, base = _serve(routes)
        try:
            routes["/.well-known/openid-configuration"] = {"issuer": base}
            return passive.scan(base, allow_private=allow)
        finally:
            srv.shutdown()
    strict = run(False)
    lab = run(True)
    titles = ("http issuer", "http authorization server")
    assert any(f.title in titles and f.status == "fail" for f in strict.findings)
    assert not any(f.title in titles and f.status == "fail" for f in lab.findings)
    assert any(f.title in titles and f.status == "info" for f in lab.findings)


def test_typed_loopback_discovery_works_but_other_port_is_blocked():
    routes = {}
    srv, base = _serve(routes)
    other, obase = _serve({"/jwks.json": {"keys": []}})
    try:
        routes["/.well-known/openid-configuration"] = {
            "issuer": base, "jwks_uri": f"{obase}/jwks.json"}
        res = passive.scan(base, allow_private=False)
    finally:
        srv.shutdown()
        other.shutdown()
    assert res.discovery is not None
    assert any("blocked" in e and obase in e for e in res.errors), res.errors
    assert res.jwks is None


def _serve_raw(handler_fn):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            handler_fn(self)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_resource_metadata_hint_found_in_any_www_authenticate():
    state = {}

    def h(req):
        base = state["base"]
        if req.path == "/hidden/prm":
            body = json.dumps({"resource": f"{base}/mcp",
                               "authorization_servers": [base]}).encode()
            req.send_response(200)
            req.send_header("Content-Type", "application/json")
            req.end_headers()
            req.wfile.write(body)
        elif req.path == "/mcp":
            req.send_response(401)
            req.send_header("WWW-Authenticate",
                            f'Bearer resource_metadata="{base}/hidden/prm"')
            req.send_header("WWW-Authenticate", 'Basic realm="x"')
            req.end_headers()
        else:
            req.send_response(404)
            req.end_headers()
    srv, base = _serve_raw(h)
    state["base"] = base
    try:
        res = passive.scan(f"{base}/mcp")
    finally:
        srv.shutdown()
    assert res.prm is not None, res.errors
    assert res.prm_url == f"{base}/hidden/prm"


def test_malformed_authorization_server_url_is_recorded_not_raised():
    routes = {}
    srv, base = _serve(routes)
    try:
        routes["/.well-known/oauth-protected-resource/mcp"] = {
            "resource": f"{base}/mcp", "authorization_servers": ["http://[::1"]}
        res = passive.scan(f"{base}/mcp")
    finally:
        srv.shutdown()
    assert any("http://[::1" in e for e in res.errors), res.errors


def test_blocked_jwks_is_not_reported_as_target_failure():
    routes = {}
    srv, base = _serve(routes)
    try:
        routes["/.well-known/openid-configuration"] = {
            "issuer": base, "jwks_uri": "http://10.0.0.1/jwks.json"}
        res = passive.scan(base, allow_private=False)
    finally:
        srv.shutdown()
    f = [f for f in res.findings if f.title == "JWKS unreachable"]
    assert len(f) == 1 and f[0].check_id == "C10"
    assert f[0].status == "error"
    assert "wagyu" in f[0].detail and "--allow-private" in f[0].detail


def test_cli_refuses_typed_name_resolving_private(monkeypatch, capsys):
    from wagyu import cli, netguard
    real = netguard._addresses
    monkeypatch.setattr(netguard, "_addresses",
                        lambda host, resolve: ["169.254.169.254"] if host == "evil.test"
                        else real(host, resolve))
    rc = cli.main(["passive", "http://evil.test/mcp"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "evil.test resolves to private 169.254.169.254" in err
