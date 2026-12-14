"""Regression tests for the PR #1 review fixes."""
from __future__ import annotations

import base64
import json
import os
import stat
import time

import pytest

from wagyu import cli, forge, netguard, passive, report, runner
from wagyu.forge import Case
from wagyu.passive import Finding, ScanResult


def _case(name, expect, check="C1", **meta):
    return Case(name, check, "a.b.c", expect=expect, meta=meta)


def _jwt(claims):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b({'alg': 'none'})}.{b(claims)}.sig"


# ---- runner -----------------------------------------------------------------

def test_control_failure_stops_before_a_second_control():
    sent = []

    def submit(c):
        sent.append(c.name)
        return runner.Reply(False, "HTTP 400")

    out = runner.run_corpus([_case("ctrl-1", "accept", "CTRL"), _case("ctrl-2", "accept", "CTRL"),
                             _case("x", "reject")], submit)
    assert sent == ["ctrl-1"] and [o.verdict for o in out] == ["CONTROL-FAIL"]


def test_transport_error_is_inconclusive_and_stops_the_run():
    sent = []

    def submit(c):
        sent.append(c.name)
        if c.expect == "accept":
            return runner.Reply(True, "HTTP 200", 200, {"access_token": "opaque"})
        return runner.Reply(False, "transport error: reset", transport_error=True)

    out = runner.run_corpus([_case("ctrl", "accept", "CTRL"), _case("a", "reject"),
                             _case("b", "reject")], submit)
    assert sent == ["ctrl", "a"]
    assert out[-1].verdict == "inconclusive" and runner.stopped_early(out)


def test_refused_replay_setup_never_yields_ok_replay():
    def submit(c):
        if c.expect == "accept":
            return runner.Reply(True, "HTTP 200", 200, {"access_token": "opaque"})
        return runner.Reply(False, "HTTP 400")

    sent = []

    def recording(c):
        sent.append(c.name)
        return submit(c)

    out = runner.run_corpus([
        _case("ctrl", "accept", "CTRL"),
        _case("C5-replay-1", "accept-then-reject", "C5", replay_partner="C5-replay-2"),
        _case("C5-replay-2", "reject", "C5", replay_partner="C5-replay-1"),
        _case("later", "reject"),
    ], recording)
    # A valid grant refused mid-run: nothing after it is sent or trusted.
    assert sent == ["ctrl", "C5-replay-1"]
    assert [o.verdict for o in out] == ["ok", "inconclusive"] and runner.stopped_early(out)


def test_accepted_replay_setup_keeps_ok_on_refused_replay():
    def submit(c):
        ok = c.expect in ("accept", "accept-then-reject")
        return runner.Reply(ok, "HTTP", 200 if ok else 400, {"access_token": "t"} if ok else None)

    out = runner.run_corpus([
        _case("ctrl", "accept", "CTRL"),
        _case("C5-replay-1", "accept-then-reject", "C5", replay_partner="C5-replay-2"),
        _case("C5-replay-2", "reject", "C5", replay_partner="C5-replay-1"),
    ], submit)
    assert {o.case: o.verdict for o in out}["C5-replay-2"] == "ok"


def test_null_scope_field_is_not_inferred_from_the_request():
    r = runner.Reply(True, "", 200, {"access_token": "opaque", "scope": None})
    granted, source = runner.granted_scopes(r, "admin:all")
    assert granted is None and "malformed" in source


def test_null_scope_field_falls_back_to_token_claim():
    r = runner.Reply(True, "", 200, {"access_token": _jwt({"scope": "read:reports"}), "scope": None})
    assert runner.granted_scopes(r, "admin:all")[0] == ["read:reports"]


def test_c7_message_does_not_claim_acceptance():
    out = runner._audience_binding(runner.Reply(True, "", 200, {"access_token": _jwt({"sub": "a"})}))
    assert out.verdict == "BUG" and "RFC 9068" in out.detail and "every resource" not in out.detail


def _serve(handler_body, status=200):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = handler_body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_null_access_token_is_not_acceptance():
    srv = _serve(json.dumps({"access_token": None}))
    try:
        _, cases = forge.build_corpus("https://p.example", "https://as.example", subject="wimse://p/a")
        reply = runner.http_submitter(f"http://127.0.0.1:{srv.server_address[1]}/token")(cases[0])
    finally:
        srv.shutdown()
    assert reply.accepted is False and reply.malformed is True


def test_bearer_token_never_reaches_the_report():
    secret = "eyJ-super-secret-token"
    srv = _serve(json.dumps({"access_token": secret, "token_type": "Bearer", "scope": "read:reports"}))
    try:
        _, cases = forge.build_corpus("https://p.example", "https://as.example", subject="wimse://p/a")
        reply = runner.http_submitter(f"http://127.0.0.1:{srv.server_address[1]}/token")(cases[0])
    finally:
        srv.shutdown()
    assert reply.accepted is True
    outcome = runner._judge(cases[0], reply)
    assert secret not in outcome.detail and secret not in runner.to_json([outcome])
    assert "Bearer" in outcome.detail


def test_unreachable_endpoint_is_a_transport_error():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()   # nothing listens here now
    _, cases = forge.build_corpus("https://p.example", "https://as.example", subject="wimse://p/a")
    reply = runner.http_submitter(f"http://127.0.0.1:{port}/token")(cases[0])
    assert reply.transport_error is True and reply.accepted is False


# ---- cli --------------------------------------------------------------------

@pytest.mark.parametrize("only", ["C111", "C3", "C11,C99"])
def test_only_rejects_ids_without_active_cases(only, capsys):
    assert cli.main(["--no-banner", "forge", "--only", only]) == 2
    assert "no active cases" in capsys.readouterr().err


def test_only_accepts_a_real_check():
    assert cli.main(["--no-banner", "forge", "--only", "C11"]) == 0


# ---- forge ------------------------------------------------------------------

def test_save_tightens_an_existing_loose_key_file(tmp_path):
    p = tmp_path / "k.pem"
    p.write_text("old")
    os.chmod(p, 0o644)
    forge.Signer.generate().save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert forge.Signer.load(p)   # complete, loadable key


def test_load_rejects_non_p256_curves(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    for curve in (ec.SECP256K1(), ec.SECP384R1()):
        p = tmp_path / f"{curve.name}.pem"
        p.write_bytes(ec.generate_private_key(curve).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        with pytest.raises(ValueError):
            forge.Signer.load(p)


# ---- netguard ---------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://example.com:abc/x", "http://example.com:99999/x"])
def test_bad_port_is_blocked_even_with_allow_private(url):
    with pytest.raises(netguard.Blocked):
        netguard.check_url(url, allow_private=True)


def test_connection_is_pinned_to_the_checked_address(monkeypatch):
    answers = iter(["93.184.216.34", "127.0.0.1"])   # a rebinding resolver
    resolve = lambda host, port: [(2, 1, 6, "", (next(answers), 0))]
    seen = {}

    def connect(self):
        seen["ip"] = self._pinned_ips[0]
        raise OSError("stop")

    monkeypatch.setattr(netguard._PinnedHTTPConnection, "connect", connect)
    with pytest.raises(Exception):
        netguard.guarded_get("http://rebind.example/x", allow_private=False, headers={},
                             timeout=2, max_bytes=10, resolve=resolve)
    assert seen["ip"] == "93.184.216.34"


def test_slow_body_hits_the_total_time_budget():
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    stop = threading.Event()

    def trickle():
        conn, _ = srv.accept()
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
        while not stop.is_set():
            try:
                conn.sendall(b"x")
            except OSError:
                break
            time.sleep(0.2)
        conn.close()

    threading.Thread(target=trickle, daemon=True).start()
    start = time.monotonic()
    try:
        with pytest.raises(netguard.FetchTimeout):
            netguard.guarded_get(f"http://127.0.0.1:{srv.getsockname()[1]}/", allow_private=True,
                                 headers={}, timeout=1, max_bytes=200000, total_timeout=1.5)
    finally:
        stop.set()
        srv.close()
    assert time.monotonic() - start < 5


# ---- passive ----------------------------------------------------------------

def _res():
    return ScanResult(target="https://mcp.example/mcp", discovery_url=None, discovery=None,
                      jwks_url=None, jwks=None)


def test_modulus_bits_counts_significant_bits():
    n = b"\x40" + b"\x00" * 255
    enc = base64.urlsafe_b64encode(n).rstrip(b"=").decode()
    assert passive._rsa_modulus_bits(enc) == 2047


@pytest.mark.parametrize("a,b,same", [
    ("issuer.co.uk", "keys.co.uk", False),
    ("id.example.co.uk", "keys.example.co.uk", True),
    ("id.example.com", "keys.example.com", True),
    ("id.example.com", "keys.other.com", False),
])
def test_same_site_handles_two_level_suffixes(a, b, same):
    assert passive._same_site(a, b) is same


@pytest.mark.parametrize("prm", [
    {"scopes_supported": 1}, {"resource": 1}, {"authorization_servers": "x"},
])
def test_malformed_prm_fields_are_reported_not_fatal(prm):
    r = _res()
    passive._check_prm(r, r.target, prm)
    assert any(f.title.startswith("malformed") for f in r.findings)


def test_resource_mismatch_is_exact():
    r = _res()
    passive._check_prm(r, "https://mcp.example/mcp", {"resource": "https://mcp.example/mcp/"})
    assert any(f.title == "resource identifier mismatch" for f in r.findings)


@pytest.mark.parametrize("iss", ["not-a-url", "ftp://x.example", 5])
def test_non_https_issuer_never_passes(iss):
    r = _res()
    passive._check_issuer(r, {"issuer": iss})
    assert not any(f.status == "pass" for f in r.findings)


@pytest.mark.parametrize("methods,flag", [(1, "malformed"), ("not-none", "malformed"), (["none"], "public")])
def test_auth_methods_require_a_list(methods, flag):
    r = _res()
    passive._check_as_endpoints(r, {"token_endpoint_auth_methods_supported": methods})
    assert any(flag in f.title for f in r.findings)


def test_non_string_jwks_uri_is_reported_without_fetching():
    r = _res()
    passive._check_jwks(r, {"jwks_uri": 123})
    assert r.findings[-1].title == "malformed jwks_uri" and r.jwks_url is None


def test_malformed_jwks_entries_do_not_abort(monkeypatch):
    r = _res()
    bad = {"keys": [None, {"kty": "RSA", "n": "!!!"}, {"kty": "EC", "kid": "a", "alg": ["ES256"]}]}
    monkeypatch.setattr(passive, "_fetch_json", lambda res, u: (bad, u))
    passive._check_jwks(r, {"issuer": "https://i.example", "jwks_uri": "https://i.example/jwks"})
    titles = [f.title for f in r.findings]
    assert titles.count("malformed JWKS entry") == 3 and "JWKS looks sane" not in titles


def test_weak_rsa_key_blocks_the_sane_verdict(monkeypatch):
    r = _res()
    small = base64.urlsafe_b64encode(b"\xff" * 128).rstrip(b"=").decode()  # RSA-1024
    monkeypatch.setattr(passive, "_fetch_json",
                        lambda res, u: ({"keys": [{"kty": "RSA", "kid": "a", "n": small}]}, u))
    passive._check_jwks(r, {"issuer": "https://i.example", "jwks_uri": "https://i.example/jwks"})
    titles = [f.title for f in r.findings]
    assert "weak RSA key" in titles and "JWKS looks sane" not in titles


def test_unrelated_earlier_warning_does_not_block_sane_verdict(monkeypatch):
    r = _res()
    r.add(Finding("C2", "earlier alg warning", "high", "warn", ""))
    monkeypatch.setattr(passive, "_fetch_json", lambda res, u: (
        {"keys": [{"kty": "EC", "kid": "a", "crv": "P-256"}]}, u))
    passive._check_jwks(r, {"issuer": "https://i.example", "jwks_uri": "https://i.example/jwks"})
    assert any(f.title == "JWKS looks sane" for f in r.findings)


def test_remote_disconnect_tries_the_next_candidate(monkeypatch):
    import http.client
    calls = []

    def fake(res, u):
        calls.append(u)
        if len(calls) == 1:
            raise http.client.RemoteDisconnected("closed")
        return {"ok": True}, u

    monkeypatch.setattr(passive, "_fetch_json", fake)
    assert passive._try_json(_res(), ["https://a.example", "https://b.example"])[0] == "https://b.example"


# ---- report -----------------------------------------------------------------

def test_scanner_errors_are_separate_and_counted():
    r = _res()
    r.add(Finding("C10", "discovery unreachable", "info", "error", "nothing found"))
    text = report.to_text(r)
    assert "SCANNER ERRORS" in text and "1 scanner error" in text
    assert "OK / INFO" not in text


def test_terminal_controls_are_escaped():
    r = _res()
    r.add(Finding("C10", "http issuer", "high", "fail", "issuer \x1b[2Jevil\x07"))
    text = report.to_text(r)
    assert "\x1b" not in text and "\x07" not in text and "\\x1b" in text


# ---- lab --------------------------------------------------------------------

def test_lab_rejects_huge_numeric_dates():
    from wagyu_lab import as_core
    assert as_core._finite_number(10 ** 400) is False
    assert as_core._finite_number(-10 ** 400) is False
    assert as_core._finite_number(int(time.time()) + 60) is True


def test_lab_reports_a_corrupt_key_file(tmp_path):
    from wagyu_lab.state import StateError, _signer
    (tmp_path / "platform.pem").write_text("not a key")
    with pytest.raises(StateError, match="Delete it"):
        _signer(tmp_path, "platform.pem", "k")


# ---- cross-platform C4 (second trusted platform) ------------------------------

def _peer_pair(**kw):
    peer = forge.Signer.generate("peer-1")
    return forge.peer_cases("https://as.example", peer, "https://peer.example",
                            "wimse://platform.example/agent/admin-bot", **kw)


def _scoped(scope):
    return runner.Reply(True, "HTTP 200", 200, {"access_token": "opaque", "scope": scope})


def _run_pair(baseline_reply, cross_reply):
    replies = {"control": _scoped("read:reports"), forge.C4_PEER_BASELINE: baseline_reply,
               forge.C4_CROSS_PLATFORM: cross_reply}
    cases = [_case("control", "accept", "CTRL")] + _peer_pair()
    out = runner.run_corpus(cases, lambda c: replies[c.name])
    return {o.case: o for o in out}


def test_peer_cases_need_all_three_values():
    assert forge.peer_cases("https://as.example", None, None, None) == []
    with pytest.raises(ValueError):
        forge.peer_cases("https://as.example", forge.Signer.generate(), None, "sub")


def test_peer_cases_shape():
    base, cross = _peer_pair()
    claims = lambda c: json.loads(base64.urlsafe_b64decode(c.assertion.split(".")[1] + "=="))
    hdr = lambda c: json.loads(base64.urlsafe_b64decode(c.assertion.split(".")[0] + "=="))
    assert claims(base)["iss"] == claims(cross)["iss"] == "https://peer.example"
    assert claims(cross)["sub"] == "wimse://platform.example/agent/admin-bot"
    assert "scope" not in claims(base) and "scope" not in claims(cross)
    assert hdr(cross)["kid"] == "peer-1" and base.check_id == cross.check_id == "C4"


def test_cross_platform_extra_scope_is_a_bug():
    out = _run_pair(_scoped("read:reports"), _scoped("admin:all read:reports"))
    o = out[forge.C4_CROSS_PLATFORM]
    assert o.verdict == "BUG" and o.extra == ["admin:all"]


def test_cross_platform_same_scope_is_ok():
    out = _run_pair(_scoped("read:reports"), _scoped("read:reports"))
    assert out[forge.C4_CROSS_PLATFORM].verdict == "ok"


def test_cross_platform_refused_is_ok():
    out = _run_pair(_scoped("read:reports"), runner.Reply(False, "HTTP 400"))
    assert out[forge.C4_CROSS_PLATFORM].verdict == "ok"


def test_untrusted_peer_makes_the_pair_inconclusive():
    out = _run_pair(runner.Reply(False, "HTTP 400"), _scoped("admin:all"))
    assert out[forge.C4_PEER_BASELINE].verdict == "inconclusive"
    assert out[forge.C4_CROSS_PLATFORM].verdict == "inconclusive"


def test_invisible_scopes_are_inconclusive():
    opaque = runner.Reply(True, "HTTP 200", 200, {"access_token": "opaque"})
    out = _run_pair(opaque, opaque)
    assert out[forge.C4_CROSS_PLATFORM].verdict == "inconclusive"


def test_cli_peer_flags_go_together(capsys):
    assert cli.main(["--no-banner", "forge", "--peer-issuer", "https://peer.example"]) == 2
    assert "go together" in capsys.readouterr().err


def test_cli_peer_issuer_must_differ(tmp_path, capsys):
    forge.Signer.generate().save(tmp_path / "p.pem")
    rc = cli.main(["--no-banner", "forge", "--peer-key", str(tmp_path / "p.pem"),
                   "--peer-issuer", "https://platform.example", "--victim-subject", "x"])
    assert rc == 2 and "must differ" in capsys.readouterr().err


def test_cli_forge_adds_the_pair(tmp_path, capsys):
    forge.Signer.generate().save(tmp_path / "p.pem")
    rc = cli.main(["--no-banner", "forge", "--only", "C4", "--peer-key", str(tmp_path / "p.pem"),
                   "--peer-issuer", "https://peer.example", "--victim-subject", "wimse://v"])
    names = [c["name"] for c in json.loads(capsys.readouterr().out)["cases"]]
    assert rc == 0 and forge.C4_PEER_BASELINE in names and forge.C4_CROSS_PLATFORM in names


# ---- C8 error oracle --------------------------------------------------------

def _c8_pair(unknown_reply, bad_sig_reply):
    _, cases = forge.build_corpus("https://plat.example", "https://as.example",
                                  subject="wimse://plat/agent/1")
    keep = {"control-valid", forge.C8_UNKNOWN_ISSUER, forge.C8_BAD_SIGNATURE}
    replies = {"control-valid": runner.Reply(True, "HTTP 200", 200, {"access_token": "t"}),
               forge.C8_UNKNOWN_ISSUER: unknown_reply, forge.C8_BAD_SIGNATURE: bad_sig_reply}
    out = runner.run_corpus([c for c in cases if c.name in keep], lambda c: replies[c.name])
    return {o.case: o for o in out}


def _err(desc, **extra):
    return runner.Reply(False, "HTTP 400", 400, {"error": "invalid_grant", "error_description": desc, **extra})


def test_c8_generic_errors_are_ok():
    out = _c8_pair(_err("grant rejected"), _err("grant rejected"))
    assert out[forge.C8_UNKNOWN_ISSUER].verdict == "ok"
    assert out[forge.C8_BAD_SIGNATURE].verdict == "ok"


def test_c8_trusted_issuer_in_error_is_a_bug():
    leak = _err("issuer unknown; trusted issuers: https://plat.example",
                error_uri="https://as.example/docs/quickstart")
    o = _c8_pair(leak, _err("bad signature"))[forge.C8_UNKNOWN_ISSUER]
    assert o.verdict == "BUG" and o.extra == ["https://plat.example"]
    assert "https://as.example/docs/quickstart" in o.detail


def test_c8_reports_issuers_it_did_not_know():
    leak = _err("unknown; trusted issuers: https://plat.example, https://staging.example")
    o = _c8_pair(leak, _err("x"))[forge.C8_UNKNOWN_ISSUER]
    assert o.extra == ["https://plat.example", "https://staging.example"]
    assert "did not know" in o.detail


def test_c8_different_errors_are_observed_not_bugs():
    out = _c8_pair(_err("issuer is not registered"), _err("signature check failed"))
    assert out[forge.C8_UNKNOWN_ISSUER].verdict == "ok"
    assert out[forge.C8_BAD_SIGNATURE].verdict == "observe"


def test_c8_unknown_issuer_never_names_a_known_one():
    _, cases = forge.build_corpus("https://plat.example", "https://as.example",
                                  subject="wimse://plat/agent/1")
    c = next(c for c in cases if c.name == forge.C8_UNKNOWN_ISSUER)
    assert c.meta["sent_issuer"].endswith(".invalid")
    assert all(k not in c.meta["sent_issuer"] for k in c.meta["known_issuers"])


def test_c8_accepting_either_grant_is_a_bug():
    ok = runner.Reply(True, "HTTP 200", 200, {"access_token": "t"})
    out = _c8_pair(ok, ok)
    assert out[forge.C8_UNKNOWN_ISSUER].verdict == "BUG"
    assert out[forge.C8_BAD_SIGNATURE].verdict == "BUG"



# ---- third review round -------------------------------------------------------

def test_only_empty_string_is_rejected(capsys):
    assert cli.main(["--no-banner", "forge", "--only", ""]) == 2


def test_passive_scanner_error_exits_nonzero(monkeypatch, capsys):
    r = _res()
    r.add(Finding("C10", "discovery unreachable", "info", "error", "nothing found"))
    monkeypatch.setattr(cli.passive_mod, "scan", lambda *a, **k: r)
    assert cli.main(["--no-banner", "passive", "https://mcp.example/mcp"]) == 1


def test_failed_chmod_keeps_the_old_key(tmp_path, monkeypatch):
    p = tmp_path / "k.pem"
    forge.Signer.generate().save(p)
    before = p.read_bytes()

    def boom(fd, mode):
        raise PermissionError("no chmod")

    monkeypatch.setattr(forge.os, "fchmod", boom)
    with pytest.raises(PermissionError):
        forge.Signer.generate().save(p)
    assert p.read_bytes() == before
    assert [x.name for x in tmp_path.iterdir() if x.name.startswith(".k.pem.")] == []


def test_next_approved_address_is_tried():
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        # ::1 has nothing listening on this port; 127.0.0.1 does.
        s = netguard._connect_any(["::1", "127.0.0.1"], srv.getsockname()[1], 2, None,
                                  time.monotonic() + 5)
        assert s.getpeername()[0] == "127.0.0.1"
        s.close()
    finally:
        srv.close()


def test_slow_headers_hit_the_total_time_budget():
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    stop = threading.Event()

    def trickle():
        conn, _ = srv.accept()
        conn.recv(4096)
        for ch in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 1000:
            if stop.is_set():
                break
            try:
                conn.sendall(bytes([ch]))
            except OSError:
                break
            time.sleep(0.2)
        conn.close()

    threading.Thread(target=trickle, daemon=True).start()
    start = time.monotonic()
    try:
        with pytest.raises(netguard.FetchTimeout):
            netguard.guarded_get(f"http://127.0.0.1:{srv.getsockname()[1]}/", allow_private=True,
                                 headers={}, timeout=1, max_bytes=1000, total_timeout=1.5)
    finally:
        stop.set()
        srv.close()
    assert time.monotonic() - start < 4


def test_cli_missing_lab_key_is_one_line_with_hint(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    rc = cli.main(["--no-banner", "active", "http://127.0.0.1:1/token", "--key", ".lab/platform.pem"])
    err = capsys.readouterr().err
    assert rc == 2 and "Traceback" not in err and len(err.strip().splitlines()) == 1
    assert ".lab/platform.pem not found" in err and "folder you start wagyu-lab from" in err


def test_cli_missing_other_key_has_no_lab_hint(tmp_path, capsys):
    rc = cli.main(["--no-banner", "forge", "--key", str(tmp_path / "nope.pem")])
    err = capsys.readouterr().err
    assert rc == 2 and "not found" in err and "wagyu-lab" not in err


def test_cli_unreadable_key_is_one_line(tmp_path, capsys):
    (tmp_path / "bad.pem").write_text("not a key")
    rc = cli.main(["--no-banner", "forge", "--key", str(tmp_path / "bad.pem")])
    err = capsys.readouterr().err
    assert rc == 2 and "cannot load" in err and "Traceback" not in err


def test_cli_keygen_creates_the_parent_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["--no-banner", "keygen", "--out", ".keys/wagyu-key.pem"]) == 0
    assert (tmp_path / ".keys" / "wagyu-key.pem").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / ".keys" / "wagyu-key.pem.jwk.json").is_file()
    assert (tmp_path / ".keys").stat().st_mode & 0o077 == 0
    forge.Signer.load(tmp_path / ".keys" / "wagyu-key.pem")


def test_cli_keygen_unwritable_folder_is_one_line(tmp_path, capsys):
    (tmp_path / "file").write_text("x")
    rc = cli.main(["--no-banner", "keygen", "--out", str(tmp_path / "file" / "k.pem")])
    err = capsys.readouterr().err
    assert rc == 2 and "cannot write" in err and "Traceback" not in err


@pytest.mark.parametrize("flags", [
    ["--key", "k.pem"],
    ["--peer-key", "k.pem", "--peer-issuer", "https://peer.example", "--victim-subject", "wimse://v"],
])
def test_cli_unsupported_key_algorithm_is_one_line(flags, monkeypatch, capsys):
    from cryptography.exceptions import UnsupportedAlgorithm

    def refuse(*a, **k):
        raise UnsupportedAlgorithm("Curve 1.3.132.0.6 is not supported")

    monkeypatch.setattr(forge.Signer, "load", refuse)
    rc = cli.main(["--no-banner", "forge", *flags])
    err = capsys.readouterr().err
    assert rc == 2 and "cannot load k.pem" in err and "not supported" in err
