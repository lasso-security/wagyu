"""SSRF guard for fetches of URLs a scanned server supplies.

Passive mode follows URLs the target hands back (authorization_servers,
resource_metadata, jwks_uri, redirects). A hostile target could point those at
cloud metadata (169.254.169.254), loopback services or file: URLs. Every such
fetch goes through here.

DNS rebinding: the check resolves the name once, and the connection then goes
to an address from that same, approved answer. The name is never resolved a
second time, so a rebinding server cannot swap in a private address between the
check and the connect. TLS still verifies the certificate against the original
hostname. With --allow-private nothing is blocked, so nothing is pinned.

Time: one elapsed-time budget covers the connection, the body read and every
redirect hop, so a server that trickles bytes cannot hold a scan open.
"""

from __future__ import annotations

import functools
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

ALLOWED_SCHEMES = ("http", "https")


class Blocked(ValueError):
    """A URL was refused by the guard."""


class FetchTimeout(TimeoutError):
    """The fetch ran past its total time budget (scanner-side, not the target's verdict)."""


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_V4COMPAT = ipaddress.ip_network("::/96")
_6TO4 = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")


def _embedded_v4(addr: ipaddress.IPv6Address) -> Optional[ipaddress.IPv4Address]:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    n = int(addr)
    if addr in _NAT64 or addr in _V4COMPAT:
        return ipaddress.IPv4Address(n & 0xFFFFFFFF)
    if addr in _6TO4:
        return ipaddress.IPv4Address((n >> 80) & 0xFFFFFFFF)
    return None


def is_blocked_ip(ip: str) -> bool:
    """True for any address that is not globally routable unicast.

    IPv4 embedded in IPv6 (mapped, NAT64, IPv4-compatible, 6to4) is extracted and
    checked too; NAT64 local-use and Teredo are blocked outright. Unparseable
    input counts as blocked."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _NAT64_LOCAL or addr in _TEREDO:
            return True
        v4 = _embedded_v4(addr)
        if v4 is not None and is_blocked_ip(str(v4)):
            return True
    return (not addr.is_global) or addr.is_multicast


def _addresses(host: str, resolve) -> list[str]:
    return [info[4][0] for info in resolve(host, None)]


def is_private_host(host: str, resolve=socket.getaddrinfo) -> bool:
    """True if the host is, or resolves to, a blocked address. Unresolvable is False."""
    try:
        return any(is_blocked_ip(a) for a in _addresses(host, resolve))
    except (OSError, ValueError):
        return False


_NETLOC_OK = re.compile(r"[A-Za-z0-9.\-:\[\]]+")
_DEFAULT_PORT = {"http": 80, "https": 443}


def _origin(url: str) -> tuple[str, str, Optional[int]]:
    try:
        p = urlparse(url)
    except ValueError:
        return "", "", None
    scheme = p.scheme.lower()
    try:
        port = p.port or _DEFAULT_PORT.get(scheme)
    except ValueError:
        port = None
    return scheme, (p.hostname or "").lower(), port


def _is_literal_loopback_or_ip(host: str) -> bool:
    """True for an IP literal or the name localhost: what the user typed IS the
    address, so no resolver can swap it for another."""
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class TrustedOrigin:
    """The origin the user typed, pinned to the addresses it first resolved to.
    The private-address check is skipped only for this exact origin (scheme,
    host, port) and only while the host still resolves inside `addrs`.

    Only an IP literal or localhost may be private here. A typed DNS name that
    resolves to any non-public address is refused up front (Blocked) unless
    allow_private: otherwise a hostile name pointing at 169.254.169.254 would
    let target-chosen paths on that origin through."""
    origin: tuple
    addrs: frozenset

    @classmethod
    def from_url(cls, url: str, resolve=socket.getaddrinfo, *,
                 allow_private: bool = False) -> "TrustedOrigin":
        o = _origin(url)
        try:
            addrs = frozenset(_addresses(o[1], resolve)) if o[1] else frozenset()
        except (OSError, ValueError):
            addrs = frozenset()
        if not allow_private and o[1] and not _is_literal_loopback_or_ip(o[1]):
            for a in sorted(addrs):
                if is_blocked_ip(a):
                    raise Blocked(f"{o[1]} resolves to private {a}; pass "
                                  f"--allow-private to scan internal servers")
        return cls(o, addrs)


def check_url(url: str, *, allow_private: bool, resolve=socket.getaddrinfo,
              trusted: Optional[TrustedOrigin] = None) -> Optional[list[str]]:
    """Raise Blocked unless the URL is well-formed http(s) and (unless
    allow_private, or it is the trusted origin on its pinned addresses) every
    address its host resolves to is public. Scheme, syntax and port checks are
    unconditional.

    Returns the approved addresses, for the caller to connect to; None when
    allow_private skipped resolution."""
    try:
        p = urlparse(url)
        host = p.hostname
        username = p.username
        p.port  # raises ValueError on a non-numeric or out-of-range port
    except ValueError:
        raise Blocked("malformed URL") from None
    if p.scheme.lower() not in ALLOWED_SCHEMES:
        raise Blocked(f"scheme {p.scheme!r} not allowed")
    if not host:
        raise Blocked("missing host")
    # urllib connects to the raw netloc while urlparse picks a different host
    # for some spellings (userinfo, backslash, ;, %2f), so refuse them all.
    if username is not None or not _NETLOC_OK.fullmatch(p.netloc):
        raise Blocked("malformed authority")
    if allow_private:
        return None
    try:
        addrs = _addresses(host, resolve)
    except (OSError, ValueError):
        raise Blocked("unresolvable") from None
    if not addrs:
        raise Blocked("unresolvable")
    if trusted is not None and _origin(url) == trusted.origin and set(addrs) <= trusted.addrs:
        return addrs
    for a in addrs:
        if is_blocked_ip(a):
            raise Blocked(f"{host} resolves to non-public address {a}")
    return addrs


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class _Deadline:
    """Shuts the socket down when the total time budget runs out. A socket
    timeout only bounds each read, so a server trickling the status line or
    headers byte by byte could otherwise hold the fetch open far longer."""

    def __init__(self, deadline: Optional[float]):
        self.deadline = deadline
        self.fired = False
        self._timers: list[threading.Timer] = []

    def arm(self, sock) -> None:
        if self.deadline is None:
            return

        def fire():
            self.fired = True
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        t = threading.Timer(max(0.0, self.deadline - time.monotonic()), fire)
        t.daemon = True
        t.start()
        self._timers.append(t)

    def cancel(self) -> None:
        for t in self._timers:
            t.cancel()


def _connect_any(addrs: list[str], port: int, timeout, source, deadline: Optional[float]):
    """Try each approved address in turn (no new DNS lookup) until one connects."""
    last: Optional[OSError] = None
    for ip in addrs:
        if deadline is not None and time.monotonic() >= deadline:
            break
        try:
            return socket.create_connection((ip, port), timeout, source)
        except OSError as e:
            last = e
    raise last or OSError("no approved address could be reached in time")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a pre-approved address instead of resolving the host again."""

    def __init__(self, *args, pinned_ips: Optional[list[str]] = None,
                 watch: Optional[_Deadline] = None, **kw):
        super().__init__(*args, **kw)
        self._pinned_ips = pinned_ips
        self._watch = watch or _Deadline(None)

    def _raw_connect(self):
        if not self._pinned_ips:
            return socket.create_connection((self.host, self.port), self.timeout,
                                            self.source_address)
        return _connect_any(self._pinned_ips, self.port, self.timeout, self.source_address,
                            self._watch.deadline)

    def connect(self):
        self.sock = self._raw_connect()
        self._watch.arm(self.sock)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Like _PinnedHTTPConnection; TLS SNI and certificate checks use the real hostname."""

    def __init__(self, *args, pinned_ips: Optional[list[str]] = None,
                 watch: Optional[_Deadline] = None, **kw):
        super().__init__(*args, **kw)
        self._pinned_ips = pinned_ips
        self._watch = watch or _Deadline(None)

    _raw_connect = _PinnedHTTPConnection._raw_connect

    def connect(self):
        sock = self._raw_connect()
        self._watch.arm(sock)   # the TLS handshake counts against the budget too
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ips: Optional[list[str]], watch: Optional[_Deadline]):
        super().__init__()
        self._kw = {"pinned_ips": pinned_ips, "watch": watch}

    def http_open(self, req):
        return self.do_open(functools.partial(_PinnedHTTPConnection, **self._kw), req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, pinned_ips: Optional[list[str]],
                 watch: Optional[_Deadline]):
        super().__init__(context=context)
        self._ctx = context
        self._kw = {"pinned_ips": pinned_ips, "watch": watch}

    def https_open(self, req):
        return self.do_open(functools.partial(_PinnedHTTPSConnection, **self._kw),
                            req, context=self._ctx)


def build_no_redirect_opener(context: ssl.SSLContext | None = None, *,
                             pinned_ips: Optional[list[str]] = None,
                             watch: Optional[_Deadline] = None) -> urllib.request.OpenerDirector:
    """An opener with HTTP/HTTPS only (no file:, ftp:, data:, env proxies) that
    never follows redirects. With pinned_ips, connections go only to those
    addresses (tried in order) and the hostname is not resolved again. With
    watch, the socket is shut down when its deadline passes."""
    op = urllib.request.OpenerDirector()
    for h in (_PinnedHTTPHandler(pinned_ips, watch),
              _PinnedHTTPSHandler(context or ssl.create_default_context(), pinned_ips, watch),
              _NoRedirect(),
              urllib.request.HTTPDefaultErrorHandler(),
              urllib.request.HTTPErrorProcessor()):
        op.add_handler(h)
    return op


def _read_capped(resp, max_bytes: int, deadline: float) -> bytes:
    """Read the body in whatever pieces arrive, enforcing the size cap and the
    deadline as it goes. A partial body is never returned as complete."""
    read1 = getattr(resp, "read1", None) or resp.read
    chunks, total = [], 0
    while True:
        if time.monotonic() > deadline:
            raise FetchTimeout("response read exceeded the time budget")
        chunk = read1(min(65536, max_bytes + 1 - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("response exceeds size cap")


def guarded_get(url: str, *, allow_private: bool, headers: dict[str, str],
                timeout: float, max_bytes: int, max_hops: int = 5,
                trusted: Optional[TrustedOrigin] = None,
                resolve=socket.getaddrinfo,
                total_timeout: Optional[float] = None) -> tuple[int, dict[str, str], bytes, str]:
    """GET with manual redirect handling. Returns (status, headers, body, final_url).
    A header sent more than once appears once, its values joined with ", ".

    check_url runs on every hop, and each connection goes to an address that
    check approved. `trusted` (the origin the user typed, pinned to its
    first-resolved addresses) is the only exemption from the private check; the
    scheme and syntax checks are never skipped. total_timeout (default 3x
    timeout) bounds the whole fetch, redirects included. 4xx/5xx are returned,
    not raised."""
    deadline = time.monotonic() + (total_timeout if total_timeout is not None else 3 * timeout)
    cur = url
    for _ in range(max_hops + 1):
        addrs = check_url(cur, allow_private=allow_private, resolve=resolve, trusted=trusted)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchTimeout("fetch exceeded the time budget")
        watch = _Deadline(deadline)
        opener = build_no_redirect_opener(pinned_ips=addrs or None, watch=watch)
        req = urllib.request.Request(cur, headers=headers)
        try:
            try:
                with opener.open(req, timeout=min(timeout, remaining)) as resp:
                    status, hdrs = resp.status, resp.headers
                    body = _read_capped(resp, max_bytes, deadline)
            except urllib.error.HTTPError as e:
                try:
                    status, hdrs = e.code, e.headers
                    body = _read_capped(e, max_bytes, deadline)
                finally:
                    e.close()
        except (OSError, http.client.HTTPException, ValueError) as e:
            if watch.fired and not isinstance(e, Blocked):
                raise FetchTimeout("fetch exceeded the time budget") from e
            raise
        finally:
            watch.cancel()
        if watch.fired:
            # The shutdown can look like a normal end of body; never return a
            # partial body as complete.
            raise FetchTimeout("fetch exceeded the time budget")
        # Repeated headers (several WWW-Authenticate challenges) are joined
        # with ", " (RFC 9110 5.3) so no value is lost to the last one.
        hmap: dict[str, str] = {}
        for k, v in (hdrs.items() if hdrs else []):
            key = next((x for x in hmap if x.lower() == k.lower()), k)
            hmap[key] = f"{hmap[key]}, {v}" if key in hmap else v
        loc = hdrs.get("Location") if hdrs else None
        if 300 <= status < 400 and loc:
            cur = urljoin(cur, loc)
            continue
        return status, hmap, body, cur
    raise ValueError("too many redirects")
