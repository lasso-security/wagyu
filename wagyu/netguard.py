"""SSRF guard for fetches of URLs a scanned server supplies.

Passive mode follows URLs the target hands back (authorization_servers,
resource_metadata, jwks_uri, redirects). A hostile target could point those at
cloud metadata (169.254.169.254), loopback services or file: URLs. Every such
fetch goes through here.

Residual risk: the address is checked at resolution time, then urllib resolves
the name again when it connects. A DNS-rebinding server can answer differently
the second time (TOCTOU). Pinning the connection to the checked address is not
done here; run the scanner from a host with no sensitive internal reachability.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

ALLOWED_SCHEMES = ("http", "https")


class Blocked(ValueError):
    """A URL was refused by the guard."""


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
              trusted: Optional[TrustedOrigin] = None) -> None:
    """Raise Blocked unless the URL is well-formed http(s) and (unless
    allow_private, or it is the trusted origin on its pinned addresses) every
    address its host resolves to is public. Scheme and syntax checks are
    unconditional."""
    try:
        p = urlparse(url)
        host = p.hostname
        username = p.username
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
        return
    try:
        addrs = _addresses(host, resolve)
    except (OSError, ValueError):
        raise Blocked("unresolvable") from None
    if not addrs:
        raise Blocked("unresolvable")
    if trusted is not None and _origin(url) == trusted.origin and set(addrs) <= trusted.addrs:
        return
    for a in addrs:
        if is_blocked_ip(a):
            raise Blocked(f"{host} resolves to non-public address {a}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def build_no_redirect_opener(context: ssl.SSLContext | None = None) -> urllib.request.OpenerDirector:
    """An opener with HTTP/HTTPS only (no file:, ftp:, data:, env proxies) that
    never follows redirects."""
    op = urllib.request.OpenerDirector()
    for h in (urllib.request.HTTPHandler(),
              urllib.request.HTTPSHandler(context=context or ssl.create_default_context()),
              _NoRedirect(),
              urllib.request.HTTPDefaultErrorHandler(),
              urllib.request.HTTPErrorProcessor()):
        op.add_handler(h)
    return op


def guarded_get(url: str, *, allow_private: bool, headers: dict[str, str],
                timeout: float, max_bytes: int, max_hops: int = 5,
                trusted: Optional[TrustedOrigin] = None,
                resolve=socket.getaddrinfo) -> tuple[int, dict[str, str], bytes, str]:
    """GET with manual redirect handling. Returns (status, headers, body, final_url).
    A header sent more than once appears once, its values joined with ", ".

    check_url runs on every hop. `trusted` (the origin the user typed, pinned to
    its first-resolved addresses) is the only exemption from the private check;
    the scheme and syntax checks are never skipped. 4xx/5xx are returned, not
    raised."""
    opener = build_no_redirect_opener()
    cur = url
    for _ in range(max_hops + 1):
        check_url(cur, allow_private=allow_private, resolve=resolve, trusted=trusted)
        req = urllib.request.Request(cur, headers=headers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                status, hdrs, body = resp.status, resp.headers, resp.read(max_bytes + 1)
        except urllib.error.HTTPError as e:
            status, hdrs, body = e.code, e.headers, e.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise ValueError("response exceeds size cap")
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
