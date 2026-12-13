"""Loopback-only HTTP server with a tiny router."""

from __future__ import annotations

import html
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, List, Tuple, Union
from urllib.parse import parse_qs, urlsplit

from .as_core import LabAS, _json_part
from .flags import flag_for
from .state import LabState

LOOPBACK = {"127.0.0.1", "::1", "localhost"}

MAX_BODY = 64 * 1024

Response = Tuple[int, Dict[str, str], bytes]
Pattern = Union[str, "re.Pattern[str]"]


class NotLoopback(ValueError):
    pass


class Router:
    """Route registration for labs.

    router.add_get(pattern, fn):  fn(path, query, headers) -> (status, headers, body)
    router.add_post(pattern, fn): fn(path, form, headers)  -> (status, headers, body)

    pattern is an exact path string (query string excluded) or a compiled regex
    matched with fullmatch against the path. query and form are dicts of
    name -> list of values (parse_qs shape). headers is a dict of lower-cased
    header name -> value. First registered match wins; no match gives 404.
    """

    def __init__(self) -> None:
        self._routes: Dict[str, List[Tuple[Pattern, Callable[..., Response]]]] = {"GET": [], "POST": []}

    def add_get(self, pattern: Pattern, fn: Callable[..., Response]) -> None:
        self._routes["GET"].append((pattern, fn))

    def add_post(self, pattern: Pattern, fn: Callable[..., Response]) -> None:
        self._routes["POST"].append((pattern, fn))

    def _dispatch(self, method: str, path: str, arg: dict, headers: dict) -> Response:
        for pattern, fn in self._routes[method]:
            hit = pattern == path if isinstance(pattern, str) else pattern.fullmatch(path)
            if hit:
                try:
                    return fn(path, arg, headers)
                except Exception:
                    # Never leak a traceback or internals to the client.
                    return 500, {"Content-Type": "text/plain"}, b"internal error\n"
        return 404, {"Content-Type": "text/plain"}, b"not found\n"

    def get(self, path: str, query: dict, headers: dict) -> Response:
        return self._dispatch("GET", path, query, headers)

    def post(self, path: str, form: dict, headers: dict) -> Response:
        return self._dispatch("POST", path, form, headers)


class _Handler(BaseHTTPRequestHandler):
    server_version = "wagyu-lab"

    def log_message(self, *args) -> None:  # keep test and CLI output quiet
        pass

    def _send(self, resp: Response) -> None:
        status, headers, body = resp
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _headers(self) -> dict:
        return {k.lower(): v for k, v in self.headers.items()}

    def _host_ok(self) -> bool:
        """DNS-rebinding defense: a browser tricked into calling the lab through
        an attacker's name sends that name as Host. Accept only loopback names
        with the bound port; anything else gets 421 before routing."""
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        hosts = self.headers.get_all("Host") or []
        if len(hosts) == 1 and hosts[0].strip().lower() in allowed:
            return True
        self.close_connection = True
        self._send((421, {"Content-Type": "text/plain"}, b"misdirected request: bad Host\n"))
        return False

    def do_GET(self) -> None:
        if not self._host_ok():
            return
        u = urlsplit(self.path)
        self._send(self.server.router.get(u.path, parse_qs(u.query), self._headers()))

    def do_POST(self) -> None:
        if not self._host_ok():
            return
        u = urlsplit(self.path)
        raw = self.headers.get("Content-Length")
        try:
            n = int(raw) if raw is not None else 0
        except ValueError:
            n = -1
        if n < 0:
            self.close_connection = True
            return self._send((400, {"Content-Type": "text/plain"}, b"bad content-length\n"))
        if n > MAX_BODY:
            self.close_connection = True
            return self._send((413, {"Content-Type": "text/plain"}, b"body too large\n"))
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        self._send(self.server.router.post(u.path, form, self._headers()))


class LabServer(ThreadingHTTPServer):
    allow_reuse_address = False  # a busy port must raise, not silently share
    daemon_threads = True


def make_server(host: str, port: int, state: LabState) -> ThreadingHTTPServer:
    if host not in LOOPBACK:
        raise NotLoopback(f"refusing to bind {host!r}: wagyu-lab is loopback only")
    cls = LabServer
    if host == "::1":
        class cls(LabServer):  # type: ignore[no-redef]
            address_family = socket.AF_INET6
    server = cls((host, port), _Handler)
    server.router = Router()
    server.state = state
    install_labs(server)
    return server


def _first(d: dict, k: str) -> str:
    v = d.get(k) or [""]
    return v[0]


def _jti(assertion: str):
    try:
        return _json_part(assertion.split(".")[1]).get("jti")
    except Exception:
        return None


def install_labs(server) -> None:
    """Build one LabAS (and resource server) per lab, once, with the issuer
    taken from the bound address, then register every lab route. Per-lab state
    such as jti_uses therefore persists across requests."""
    from . import platform
    from .labs import LABS, registrations_for
    from .resources import ResourceServer, json_response

    state, router, base = server.state, server.router, base_url(server)
    server.labs = {}
    rs_for = {}
    for name, lab in LABS.items():
        flag = flag_for(state.secret, name)
        server.labs[name] = LabAS(name, lab.flaws, f"{base}/lab/{name}",
                                  registrations_for(lab, state), state.as_signer, flag)
        rs_for[name] = ResourceServer(lab, server.labs[name], base, flag)

    def index(path, query, headers):
        rows = [{"name": n, "title": LABS[n].title, "issuer": a.issuer,
                 "token_endpoint": f"{a.issuer}/token", "mcp": f"{a.issuer}/mcp",
                 "writeup": f"labs/{n}.md"} for n, a in server.labs.items()]
        if "text/html" in headers.get("accept", ""):
            items = "".join(
                f"<li><b>{html.escape(r['name'])}</b>: {html.escape(r['title'])}"
                f" (issuer <code>{html.escape(r['issuer'])}</code>)</li>" for r in rows)
            page = (f"<!DOCTYPE html><html><head><title>wagyu-lab</title></head><body>"
                    f"<h1>wagyu-lab</h1><p>Deliberately vulnerable. Loopback only.</p>"
                    f"<ul>{items}</ul></body></html>")
            return 200, {"Content-Type": "text/html; charset=utf-8"}, page.encode()
        return json_response(200, {"labs": rows})

    def platform_route(make):
        def fn(path, query, headers):
            n = _first(query, "lab")
            if n not in server.labs:
                return _NOT_FOUND
            return make(n)
        return fn

    def attacker_key(n):
        if n != "sub-alone":
            return _NOT_FOUND
        return json_response(200, platform.attacker_key(state))

    router.add_get("/", index)
    router.add_get("/platform/grant", platform_route(
        lambda n: json_response(200, {"grant": platform.grant(state, server.labs[n].issuer)})))
    router.add_get("/platform/id-token", platform_route(
        lambda n: json_response(200, {"id_token": platform.id_token(state, server.labs[n].issuer)})))
    router.add_get("/platform/attacker-key", platform_route(attacker_key))
    router.add_get("/lab/error-oracle/docs/quickstart", lambda p, q, h: (
        200, {"Content-Type": "text/markdown; charset=utf-8"},
        platform.staging_quickstart(state).encode()))

    for name, lab in LABS.items():
        a, rs = server.labs[name], rs_for[name]
        pre = f"/lab/{name}"
        router.add_get(f"/.well-known/oauth-protected-resource{pre}/mcp",
                       lambda p, q, h, rs=rs: json_response(200, rs.prm()))
        router.add_get(f"/.well-known/oauth-authorization-server{pre}",
                       lambda p, q, h, a=a: json_response(200, a.metadata()))
        router.add_get(f"{pre}/jwks.json", lambda p, q, h, a=a: json_response(200, a.jwks()))
        router.add_post(f"{pre}/token", _token_route(a, lab, state, json_response))
        router.add_get(f"{pre}/mcp", rs.mcp)
        router.add_get(f"{pre}/api/reports", rs.reports)
        router.add_get(f"{pre}/api/admin", rs.admin)
        router.add_get(f"{pre}/billing/api", rs.billing)


_NOT_FOUND = (404, {"Content-Type": "text/plain"}, b"not found\n")


def _token_route(a, lab, state, json_response):
    def fn(path, form, headers):
        flat = {k: v[0] for k, v in form.items() if v}
        status, body = a.token(flat)
        if status == 200 and lab.flag_at == "token-response":
            jti = _jti(flat.get("assertion", ""))
            if jti is not None and a.jti_uses.get(jti, 0) >= 2:
                body = dict(body, lab_flag=flag_for(state.secret, lab.name))
        return json_response(status, body)
    return fn


def base_url(server) -> str:
    host, port = server.server_address[0], server.server_address[1]
    if ":" in host:
        host = f"[{host}]"
    return f"http://{host}:{port}"
