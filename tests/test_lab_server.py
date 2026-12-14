from __future__ import annotations

import ast
import errno
import http.client
import pathlib
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest

from wagyu_lab.flags import check, flag_for
from wagyu_lab.server import NotLoopback, Router, base_url, make_server
from wagyu_lab.state import LabState

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_refuses_non_loopback(tmp_path):
    with pytest.raises(NotLoopback):
        make_server("0.0.0.0", 0, LabState(tmp_path))


def test_flags_are_stable_and_unguessable(tmp_path):
    s1 = LabState(tmp_path)
    s2 = LabState(tmp_path)
    assert s1.secret == s2.secret
    f = flag_for(s1.secret, "scope-echo")
    assert re.fullmatch(r"WAGYU\{scope-echo-[0-9a-f]{12}\}", f)
    assert check(s1.secret, "scope-echo", f) and not check(s1.secret, "no-aud", f)
    assert (tmp_path / "secret").stat().st_mode & 0o777 == 0o600


def test_state_signers_persist(tmp_path):
    s1 = LabState(tmp_path)
    s2 = LabState(tmp_path)
    assert s1.platform.kid == "platform-1" and s1.evil_platform.kid == "evil-1"
    assert s1.staging.kid == "staging-1" and s1.as_signer.kid == "lab-as-1"
    assert s1.platform.public_jwk() == s2.platform.public_jwk()
    assert s1.platform.public_jwk() != s1.evil_platform.public_jwk()
    for n in ("platform.pem", "evil-platform.pem", "staging.pem", "as.pem"):
        assert (tmp_path / n).stat().st_mode & 0o777 == 0o600


def test_port_in_use_is_clear_error(tmp_path):
    a = make_server("127.0.0.1", 0, LabState(tmp_path))
    port = a.server_address[1]
    with pytest.raises(OSError):
        make_server("127.0.0.1", port, LabState(tmp_path))
    a.server_close()


def test_main_exits_nonzero_on_busy_port(tmp_path):
    a = make_server("127.0.0.1", 0, LabState(tmp_path))
    port = a.server_address[1]
    try:
        r = subprocess.run(
            [sys.executable, "-m", "wagyu_lab", "--port", str(port),
             "--state-dir", str(tmp_path / "s")],
            cwd=ROOT, capture_output=True, text=True, timeout=30)
    finally:
        a.server_close()
    assert r.returncode != 0
    assert "READY" not in r.stdout
    assert "in use" in r.stderr


def test_main_check_subcommand(tmp_path):
    f = flag_for(LabState(tmp_path).secret, "scope-echo")
    def run(flag):
        return subprocess.run(
            [sys.executable, "-m", "wagyu_lab", "check", "scope-echo", flag,
             "--state-dir", str(tmp_path)],
            cwd=ROOT, capture_output=True, text=True, timeout=30)
    ok = run(f)
    assert ok.returncode == 0 and ok.stdout.strip() == "correct"
    bad = run("WAGYU{" + "scope-echo-" + "0" * 12 + "}")
    assert bad.returncode == 1 and bad.stdout.strip() == "wrong"


def test_router_dispatch(tmp_path):
    state = LabState(tmp_path)
    server = make_server("127.0.0.1", 0, state)
    server.router.add_get("/hello", lambda path, query, headers:
                          (200, {"Content-Type": "text/plain"}, ("hi " + query.get("n", [""])[0]).encode()))
    server.router.add_post("/echo", lambda path, form, headers:
                           (201, {}, form["a"][0].encode()))
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = base_url(server)
        assert base.startswith("http://127.0.0.1:")
        assert urllib.request.urlopen(base + "/hello?n=bob").read() == b"hi bob"
        req = urllib.request.Request(base + "/echo", data=b"a=xyz", method="POST")
        resp = urllib.request.urlopen(req)
        assert resp.status == 201 and resp.read() == b"xyz"
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(base + "/nope")
        assert e.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        t.join(5)


def test_router_unit():
    r = Router()
    r.add_get(re.compile(r"/x/\d+"), lambda p, q, h: (200, {}, p.encode()))
    assert r.get("/x/12", {}, {}) == (200, {}, b"/x/12")
    assert r.get("/x/ab", {}, {})[0] == 404
    assert r.post("/x/12", {}, {})[0] == 404


def test_wagyu_does_not_import_wagyu_lab():
    for p in (ROOT / "wagyu").glob("*.py"):
        tree = ast.parse(p.read_text())
        names = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + \
                [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        assert not any(x.startswith("wagyu_lab") for x in names), p


def _serve(tmp_path):
    server = make_server("127.0.0.1", 0, LabState(tmp_path))
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, t


def _stop(server, t):
    server.shutdown()
    server.server_close()
    t.join(5)


def _post_raw(server, content_length, body=b""):
    c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    c.putrequest("POST", "/echo")
    if content_length is not None:
        c.putheader("Content-Length", content_length)
    c.endheaders(body)
    r = c.getresponse()
    out = (r.status, r.read())
    c.close()
    return out


def test_raising_route_gives_500_without_traceback(tmp_path):
    def boom(path, query, headers):
        raise RuntimeError("secret-detail")
    server, t = _serve(tmp_path)
    server.router.add_get("/boom", boom)
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(base_url(server) + "/boom")
        assert e.value.code == 500
        body = e.value.read()
        assert b"secret-detail" not in body and b"Traceback" not in body
    finally:
        _stop(server, t)


def test_bad_content_length_is_400_and_oversize_is_413(tmp_path):
    server, t = _serve(tmp_path)
    server.router.add_post("/echo", lambda p, f, h: (200, {}, b"ok"))
    try:
        assert _post_raw(server, "abc")[0] == 400
        assert _post_raw(server, "-5")[0] == 400
        assert _post_raw(server, str(64 * 1024 + 1))[0] == 413
        assert _post_raw(server, None)[0] == 200
        assert _post_raw(server, "3", b"a=b")[0] == 200
    finally:
        _stop(server, t)


def test_main_non_eaddrinuse_error_is_reported_verbatim(tmp_path, monkeypatch, capsys):
    # Inject the bind failure: whether a real low port fails depends on euid
    # and ip_unprivileged_port_start. test_main_exits_nonzero_on_busy_port
    # covers a real bind failure.
    import wagyu_lab.__main__ as lab_main

    def refuse(host, port, state):
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(lab_main, "make_server", refuse)
    rc = lab_main.main(["--port", "1", "--state-dir", str(tmp_path)])
    err = capsys.readouterr().err
    assert rc == 2
    assert "in use" not in err
    assert "cannot bind 127.0.0.1:1" in err and "Permission denied" in err


def _get_with_host(server, host):
    c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    c.putrequest("GET", "/", skip_host=True)
    if host is not None:
        c.putheader("Host", host)
    c.endheaders()
    r = c.getresponse()
    out = r.status
    r.read()
    c.close()
    return out


def test_foreign_host_header_is_refused(tmp_path):
    server, t = _serve(tmp_path)
    port = server.server_address[1]
    try:
        for good in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
            assert _get_with_host(server, good) == 200, good
        for bad in ("evil.example", f"evil.example:{port}", f"127.0.0.1:{port + 1}",
                    "127.0.0.1", None):
            assert _get_with_host(server, bad) in (400, 421), bad
    finally:
        _stop(server, t)


def test_foreign_host_header_refused_on_post(tmp_path):
    server, t = _serve(tmp_path)
    server.router.add_post("/echo", lambda p, f, h: (200, {}, b"ok"))
    try:
        c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        c.putrequest("POST", "/echo", skip_host=True)
        c.putheader("Host", "rebound.example")
        c.putheader("Content-Length", "3")
        c.endheaders(b"a=b")
        r = c.getresponse()
        assert r.status in (400, 421)
        c.close()
    finally:
        _stop(server, t)


def test_check_refuses_missing_state_dir(tmp_path):
    missing = tmp_path / "nope"
    r = subprocess.run(
        [sys.executable, "-m", "wagyu_lab", "check", "scope-echo", "WAGYU{x}",
         "--state-dir", str(missing)],
        cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert r.returncode == 2
    assert "no lab state" in r.stderr
    assert not missing.exists()


def test_corrupt_secret_is_refused(tmp_path):
    from wagyu_lab.state import StateError
    LabState(tmp_path)
    (tmp_path / "secret").write_bytes(b"")
    with pytest.raises(StateError):
        LabState(tmp_path)
    (tmp_path / "secret").write_bytes(b"x" * 31)
    with pytest.raises(StateError):
        LabState(tmp_path)


def test_corrupt_secret_main_exits_cleanly(tmp_path):
    LabState(tmp_path)
    (tmp_path / "secret").write_bytes(b"")
    r = subprocess.run(
        [sys.executable, "-m", "wagyu_lab", "check", "scope-echo", "WAGYU{x}",
         "--state-dir", str(tmp_path)],
        cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert r.returncode == 2 and "secret" in r.stderr and "Traceback" not in r.stderr


def test_new_secret_written_atomically(tmp_path, monkeypatch):
    import wagyu_lab.state as state_mod
    calls = []
    real = state_mod.os.replace
    monkeypatch.setattr(state_mod.os, "replace", lambda a, b: (calls.append((a, b)), real(a, b)))
    s = LabState(tmp_path)
    assert len(s.secret) == 32
    assert calls and str(calls[0][1]).endswith("secret")
    assert not [p.name for p in tmp_path.iterdir() if "tmp" in p.name or p.name.startswith(".")]
    assert (tmp_path / "secret").stat().st_mode & 0o777 == 0o600
