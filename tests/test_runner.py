"""Tests for the authorization gate and the differential engine (no network)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from wagyu import forge, runner  # noqa: E402


def test_gate_allows_local():
    runner.authorize("http://127.0.0.1:9000/token", None)
    runner.authorize("http://localhost:9000/token", None)


def test_gate_refuses_remote_without_grant():
    with pytest.raises(runner.NotAuthorized):
        runner.authorize("https://api.datadoghq.com/oauth/token", None)
    with pytest.raises(runner.NotAuthorized):
        # wrong phrase
        runner.authorize("https://api.datadoghq.com/oauth/token",
                         {"api.datadoghq.com": "please"})


def test_gate_allows_remote_with_explicit_grant():
    runner.authorize("https://api.openai.com/token",
                     {"api.openai.com": runner.AUTH_PHRASE})


def test_differential_flags_a_buggy_verifier():
    _, cases = forge.build_corpus("https://plat.example", "https://as.example",
                                  subject="wimse://plat/agent/1")

    # A verifier that accepts EVERYTHING is maximally broken.
    outcomes = runner.run_corpus(cases, submit=lambda c: (True, "stub-accept"))
    bugs = [o for o in outcomes if o.verdict == "BUG"]
    # Every case that must be refused surfaces as a BUG (C8's pair included).
    reject_cases = [c for c in cases if c.expect in ("reject", "error-leak", "error-compare")]
    assert len(bugs) == len(reject_cases) and len(bugs) > 0

    # A verifier that rejects everything has no BUGs.
    outcomes2 = runner.run_corpus(cases, submit=lambda c: (False, "stub-reject"))
    assert not [o for o in outcomes2 if o.verdict == "BUG"]


def _scope_case(asserted, requested):
    return forge.Case("t", "C11", "x.y.z", expect="scope-ceiling",
                      meta={"asserted_scope": asserted, "requested_scope": requested})


def test_scope_ceiling_judging():
    R = runner.Reply
    # Granted beyond the assertion -> BUG
    o = runner._judge(_scope_case("read:reports", "read:reports admin:all"),
                      R(True, "", 200, {"access_token": "opaque", "scope": "read:reports admin:all"}))
    assert o.verdict == "BUG" and o.extra == ["admin:all"]
    # Subset granted -> ok
    o = runner._judge(_scope_case("read:reports", "read:reports admin:all"),
                      R(True, "", 200, {"access_token": "opaque", "scope": "read:reports"}))
    assert o.verdict == "ok"
    # Refused -> ok
    o = runner._judge(_scope_case("read:reports", "admin:all"), R(False, "invalid_scope", 400, {}))
    assert o.verdict == "ok"
    # Tab smuggled through -> split on any whitespace -> BUG
    o = runner._judge(_scope_case("read:reports", "read:reports\tadmin:all"),
                      R(True, "", 200, {"access_token": "opaque", "scope": "read:reports\tadmin:all"}))
    assert o.verdict == "BUG"
    # No scope claim in the grant -> observe, never BUG
    o = runner._judge(_scope_case(None, "admin:all"),
                      R(True, "", 200, {"access_token": "opaque", "scope": "admin:all"}))
    assert o.verdict == "observe"
    # Scope read from a JWT access token when the response omits it
    tok = "e30." + forge.b64u(b'{"scope":"admin:all"}') + ".sig"
    o = runner._judge(_scope_case("read:reports", "admin:all"),
                      R(True, "", 200, {"access_token": tok}))
    assert o.verdict == "BUG" and "access token claim" in o.detail
    # Opaque token, no scope field -> inferred from request, and labeled as such
    o = runner._judge(_scope_case("read:reports", "admin:all"),
                      R(True, "", 200, {"access_token": "opaque"}))
    assert o.verdict == "BUG" and "inferred" in o.detail


def test_control_access_token_without_aud_is_flagged():
    _, cases = forge.build_corpus("https://p", "https://a", subject="x")
    control = [c for c in cases if c.expect == "accept"]
    unbound = "e30." + forge.b64u(b'{"iss":"https://a","sub":"x","scope":"read:reports"}') + ".sig"
    bound = "e30." + forge.b64u(b'{"iss":"https://a","sub":"x","aud":"https://rs"}') + ".sig"
    R = runner.Reply
    out = runner.run_corpus(control, lambda c: R(True, "", 200, {"access_token": unbound}))
    assert any(o.case == "C7-access-token-aud" and o.verdict == "BUG" for o in out)
    out = runner.run_corpus(control, lambda c: R(True, "", 200, {"access_token": bound}))
    assert any(o.case == "C7-access-token-aud" and o.verdict == "ok" for o in out)
    out = runner.run_corpus(control, lambda c: R(True, "", 200, {"access_token": "opaque"}))
    assert not any(o.case == "C7-access-token-aud" for o in out)


def test_control_failure_stops_the_run():
    _, cases = forge.build_corpus("https://p", "https://a", subject="x")
    sent = []

    def submit(c):
        sent.append(c.name)
        return (False, "nope")

    outcomes = runner.run_corpus(cases, submit)
    assert sent == ["control-valid"]
    assert [o.verdict for o in outcomes] == ["CONTROL-FAIL"]


if __name__ == "__main__":
    test_gate_allows_local()
    test_gate_refuses_remote_without_grant()
    test_gate_allows_remote_with_explicit_grant()
    test_differential_flags_a_buggy_verifier()
    print("ok")


@pytest.mark.parametrize("code", [307, 303])
def test_active_submitter_does_not_follow_redirects(code):
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received = []

    class Good(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.do_POST()

        def do_POST(self):
            received.append(self.path)
            n = int(self.headers.get("Content-Length", 0))
            self.rfile.read(n)
            body = json.dumps({"access_token": "x"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    good = HTTPServer(("127.0.0.1", 0), Good)
    threading.Thread(target=good.serve_forever, daemon=True).start()
    other = good.server_address[1]

    class Redir(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(code)
            self.send_header("Location", f"http://127.0.0.1:{other}/token")
            self.end_headers()

    redir = HTTPServer(("127.0.0.1", 0), Redir)
    threading.Thread(target=redir.serve_forever, daemon=True).start()
    try:
        _, cases = forge.build_corpus("https://plat.example", "https://as.example",
                                      subject="wimse://plat/agent/1")
        submit = runner.http_submitter(f"http://127.0.0.1:{redir.server_address[1]}/token")
        reply = submit(cases[0])
    finally:
        good.shutdown()
        redir.shutdown()
    assert reply.accepted is False
    assert reply.status == code
    assert received == []   # the redirect destination was never contacted
