"""Passive WAG posture scan.

Fetches only public, unauthenticated metadata (OIDC discovery + JWKS) and scores
it against the check catalog. Sends no grant and mutates no state, so it is safe
to run against any adopter. Standard library only, no third-party deps.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import urllib.error
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from . import checks, netguard
from .netguard import Blocked
from .checks import SEV

USER_AGENT = "wagyu/0.1 (+passive-posture-scan)"
TIMEOUT = 10
MAX_BYTES = 2 << 20  # 2 MiB cap on any fetched document

PRIVILEGED_SCOPE_MARKERS = (":write", "admin", "organization", "billing", "_key", "secret")

STATUS_RANK = {"fail": 3, "warn": 2, "needs-active": 1, "pass": 0, "info": 0, "error": 2}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str          # from the catalog (severity if broken)
    status: str            # fail | warn | needs-active | pass | info | error
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> tuple[int, int]:
        # Worst first: by status (actionable before passing), then severity.
        return (-STATUS_RANK.get(self.status, 0), -SEV.get(self.severity, 0))


@dataclass
class ScanResult:
    target: str
    discovery_url: str | None
    discovery: dict[str, Any] | None
    jwks_url: str | None
    jwks: dict[str, Any] | None
    role: str = "issuer"       # issuer | authorization-server
    prm_url: str | None = None
    prm: dict[str, Any] | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    allow_private: bool = False
    trusted: Optional[netguard.TrustedOrigin] = None

    def add(self, f: Finding) -> None:
        self.findings.append(f)

    def ranked(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())


def _get(res: "ScanResult", url: str, accept: str) -> tuple[int, dict[str, str], bytes, str]:
    """Guarded GET. Only the typed origin, pinned to the addresses it first
    resolved to, skips the private check; everything else, and every redirect
    hop, gets the full SSRF check."""
    return netguard.guarded_get(
        url, allow_private=res.allow_private, trusted=res.trusted,
        headers={"User-Agent": USER_AGENT, "Accept": accept},
        timeout=TIMEOUT, max_bytes=MAX_BYTES)


def _fetch(res: "ScanResult", url: str) -> tuple[bytes, str]:
    """GET a URL with TLS verification, a timeout, a size cap and the SSRF guard.
    Returns (body, final_url). Raises on transport/HTTP error or a blocked URL."""
    status, _, body, final = _get(res, url, "application/json")
    if status >= 400:
        raise ValueError(f"HTTP Error {status}")
    return body, final


def _fetch_json(res: "ScanResult", url: str) -> tuple[dict[str, Any], str]:
    body, final = _fetch(res, url)
    return json.loads(body.decode("utf-8")), final


def _err(url: str, e: Exception) -> str:
    return f"{url}: blocked: {e}" if isinstance(e, Blocked) else f"{url}: {e}"


# OSError covers resets and RemoteDisconnected (a peer closing before the status
# line); HTTPException covers protocol errors. Any of them just means "try the
# next discovery candidate", never an aborted scan.
FETCH_ERRORS = (urllib.error.URLError, Blocked, ValueError, json.JSONDecodeError, socket.timeout,
                UnicodeDecodeError, OSError, http.client.HTTPException)


def _parse(url: str):
    """urlparse that never raises: a malformed URL from the target (for example
    "http://[::1") parses as empty, so it can never crash the scan."""
    try:
        p = urlparse(url)
        p.hostname  # may raise on a bad bracketed host
        return p
    except ValueError:
        return urlparse("")


def _well_formed(url: str) -> bool:
    try:
        urlparse(url).hostname
        return True
    except ValueError:
        return False


def _origin_path(url: str) -> tuple[str, str]:
    p = urlparse(url)  # callers check _well_formed first
    return f"{p.scheme}://{p.netloc}", p.path.rstrip("/")


def _dedupe(urls: list[str]) -> list[str]:
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _try_json(res: "ScanResult", urls: list[str]) -> tuple[str | None, dict[str, Any] | None]:
    """Return the first URL in `urls` that serves a JSON object."""
    for u in urls:
        try:
            d, _ = _fetch_json(res, u)
        except FETCH_ERRORS as e:
            res.errors.append(_err(u, e))
            continue
        if isinstance(d, dict):
            return u, d
    return None, None


def _as_discovery_candidates(as_url: str) -> list[str]:
    """OIDC (appended) and RFC 8414 (path-inserted) discovery locations."""
    if ".well-known" in as_url:
        return [as_url]
    origin, path = _origin_path(as_url)
    base = as_url if as_url.endswith("/") else as_url + "/"
    return _dedupe([
        urljoin(base, ".well-known/openid-configuration"),
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{origin}/.well-known/openid-configuration{path}",
        urljoin(base, ".well-known/oauth-authorization-server"),
    ])


def _prm_from_challenge(res: "ScanResult", target: str) -> str | None:
    """Unauthenticated GET of the resource itself; an MCP server answers 401
    with WWW-Authenticate: Bearer resource_metadata="..." (RFC 9728 s5.1).
    A plain GET with no credentials is ordinary passive recon."""
    try:
        _, hdrs, _, _ = _get(res, target, "application/json, text/event-stream")
        # guarded_get joins repeated headers, so a hint in any challenge is seen.
        hdr = next((v for k, v in hdrs.items() if k.lower() == "www-authenticate"), "")
    except FETCH_ERRORS as e:
        res.errors.append(_err(f"GET {target}", e))
        return None
    m = re.search(r'resource_metadata="([^"]+)"', hdr or "")
    return m.group(1) if m else None


def _rsa_modulus_bits(n_b64url: str) -> int:
    """Significant bits of the modulus (2047 for a 256-byte value starting 0x40)."""
    pad = "=" * (-len(n_b64url) % 4)
    std = (n_b64url + pad).replace("-", "+").replace("_", "/")
    raw = base64.b64decode(std, validate=True)  # urlsafe_b64decode would skip bad chars
    return int.from_bytes(raw, "big").bit_length()


def _collect_algs(discovery: dict[str, Any]) -> set[str]:
    algs: set[str] = set()
    for k, v in discovery.items():
        if k.endswith("_alg_values_supported") and isinstance(v, list):
            algs.update(str(x) for x in v)
    return algs


def scan(target: str, role: str = "auto", *, allow_private: bool = False) -> ScanResult:
    """role: auto | issuer | as. auto = authorization-server when the target
    publishes protected-resource metadata (an MCP server), else issuer."""
    res = ScanResult(target=target, discovery_url=None, discovery=None, jwks_url=None, jwks=None,
                     allow_private=allow_private)
    # Raises Blocked when a typed DNS name resolves to a private address and
    # allow_private is off: refused up front, before any request is sent.
    res.trusted = netguard.TrustedOrigin.from_url(target, allow_private=allow_private)
    if not _well_formed(target):
        res.errors.append(f"{target}: malformed URL")
        res.add(Finding("C10", "malformed target URL", "info", "error",
                        f"Cannot parse {target!r} as a URL.", {"target": target}))
        return res

    # ---- 1. protected-resource metadata (RFC 9728), for MCP servers --------
    as_target = target
    if ".well-known" not in target:
        origin, path = _origin_path(target)
        prm_cands = _dedupe([f"{origin}/.well-known/oauth-protected-resource{path}",
                             f"{origin}/.well-known/oauth-protected-resource"])
        prm_url, prm = _try_json(res, prm_cands)
        if prm is None:
            hinted = _prm_from_challenge(res, target)
            if hinted:
                prm_url, prm = _try_json(res, [hinted])
        if prm is not None:
            res.prm_url, res.prm = prm_url, prm
            _check_prm(res, target, prm)
            servers = prm.get("authorization_servers") or []
            if isinstance(servers, list) and servers and isinstance(servers[0], str):
                as_target = servers[0]

    if role == "as" or (role == "auto" and res.prm is not None):
        res.role = "authorization-server"

    # ---- 2. authorization-server / issuer discovery -----------------------
    if not _well_formed(as_target):
        res.errors.append(f"{as_target}: malformed authorization server URL")
        res.add(Finding("C10", "discovery unreachable", "info", "error",
                        f"The advertised authorization server {as_target!r} is not "
                        f"a well-formed URL, so discovery was not attempted.",
                        {"authorization_server": as_target}))
        return res
    disc_url, discovery = _try_json(res, _as_discovery_candidates(as_target))
    res.discovery_url = disc_url
    if discovery is None:
        tried = _as_discovery_candidates(as_target)
        res.add(Finding("C10", "discovery unreachable", "info", "error",
                        f"No OIDC or RFC 8414 discovery document found for {as_target} "
                        f"(tried {len(tried)} locations). Either not a WAG authorization "
                        f"server, or discovery lives elsewhere. Supply the exact "
                        f".well-known URL.", {"tried": tried}))
        return res
    res.discovery = discovery

    _check_issuer(res, discovery)
    _check_algs(res, discovery)
    _check_grant_types(res, discovery)
    _check_resource_binding(res, discovery)
    _check_jwks(res, discovery)
    if res.role == "authorization-server":
        _check_as_endpoints(res, discovery)
    _note_active_only(res)
    return res


def _check_prm(res: ScanResult, target: str, prm: dict[str, Any]) -> None:
    """RFC 9728 protected-resource metadata checks (the MCP server itself)."""
    servers = prm.get("authorization_servers")
    scopes = prm.get("scopes_supported")
    if scopes is None:
        scopes = []
    elif not isinstance(scopes, list):
        res.add(_malformed("scopes_supported", scopes, "a list of strings"))
        scopes = []
    if servers is not None and not isinstance(servers, list):
        res.add(_malformed("authorization_servers", servers, "a list of URLs"))
    res.add(Finding("C7", "protected-resource metadata found", "info", "info",
                    f"Resource advertises authorization server(s): {servers}. "
                    f"{len(scopes)} scope(s) advertised.",
                    {"prm_url": res.prm_url, "authorization_servers": servers,
                     "scope_count": len(scopes)}))
    priv = [x for x in scopes if any(m in str(x) for m in PRIVILEGED_SCOPE_MARKERS)]
    if len(priv) >= 5:
        res.add(Finding("C11", "broad privileged scope surface", "medium", "warn",
                        f"{len(priv)} of {len(scopes)} advertised scopes are write/"
                        f"admin/org/billing/key-level (e.g. {priv[:5]}). Under WAG, "
                        f"least privilege rests entirely on the AS subsetting the "
                        f"requested scope against the agent's registration; if it "
                        f"echoes the request (the pkg/wag bug), any of these is "
                        f"reachable. Top target for the C11 scope-ceiling test.",
                        {"privileged_scopes": priv}))
    resource = prm.get("resource")
    if resource is not None and not isinstance(resource, str):
        res.add(_malformed("resource", resource, "a URL string"))
    elif resource and resource != target:
        # RFC 9728 3.3: the resource value must be identical to the URL used, so
        # even a trailing-slash difference counts.
        res.add(Finding("C7", "resource identifier mismatch", "medium", "warn",
                        f"PRM 'resource' is {resource!r} but was fetched for "
                        f"{target!r}. RFC 9728 requires them to match exactly; a "
                        f"mismatch weakens audience/resource binding and is worth "
                        f"probing.", {"resource": resource, "target": target}))
    for s in servers if isinstance(servers, list) else []:
        u = _parse(str(s))
        if u.scheme == "http":
            if res.allow_private and netguard.is_private_host(u.hostname or ""):
                res.add(Finding("C10", "http authorization server", "info", "info",
                                "http on a private host (allowed by --allow-private)",
                                {"authorization_server": s}))
                continue
            res.add(Finding("C10", "http authorization server", "high", "fail",
                            f"Resource points clients at an http authorization "
                            f"server: {s}.", {"authorization_server": s}))


def _malformed(name: str, value: Any, want: str) -> Finding:
    return Finding("C10", f"malformed {name}", "medium", "warn",
                   f"Metadata field {name} is {value!r}; it must be {want}. It was "
                   f"ignored, and checks that depend on it were skipped.",
                   {"field": name, "value": repr(value)[:200]})


def _check_issuer(res: ScanResult, d: dict[str, Any]) -> None:
    iss = d.get("issuer")
    if not iss:
        res.add(Finding("C10", "issuer missing", "medium", "warn",
                        "Discovery has no issuer field.", {}))
        return
    if not isinstance(iss, str):
        res.add(_malformed("issuer", iss, "an https URL"))
        return
    u = _parse(iss)
    if u.scheme == "http" and res.allow_private and netguard.is_private_host(u.hostname or ""):
        res.add(Finding("C10", "http issuer", "info", "info",
                        "http on a private host (allowed by --allow-private)",
                        {"issuer": iss}))
    elif u.scheme == "http":
        res.add(Finding("C10", "http issuer", "high", "fail",
                        f"Issuer uses http (not https): {iss}. The draft requires "
                        f"https; an http issuer is trivially spoofable in transit.",
                        {"issuer": iss}))
    elif u.scheme == "https" and u.hostname:
        res.add(Finding("C10", "https issuer", "high", "pass",
                        f"Issuer is https: {iss}", {"issuer": iss}))
    else:
        res.add(Finding("C10", "issuer is not an https URL", "high", "fail",
                        f"Issuer {iss!r} is not a valid https URL. The draft requires "
                        f"an https issuer identifier.", {"issuer": iss}))


def _check_algs(res: ScanResult, d: dict[str, Any]) -> None:
    algs = _collect_algs(d)
    if not algs:
        if res.role == "authorization-server":
            res.add(Finding("C2", "accepted grant algs not advertised", "high", "needs-active",
                            "The AS advertises no *_alg_values_supported. Which "
                            "signature algorithms it ACCEPTS on WAG grants (ES256 "
                            "only, or also none/HS256) can only be confirmed "
                            "actively (alg-confusion test).", {}))
        else:
            res.add(Finding("C10", "no advertised signing algs", "high", "needs-active",
                            "Issuer discovery advertises no *_alg_values_supported. "
                            "Cannot judge its signing algorithms passively.", {}))
        return
    weak = sorted(algs & checks.SYMMETRIC_OR_NONE)
    if weak:
        res.add(Finding("C2", "weak signature algorithms advertised", "critical", "fail",
                        f"Discovery advertises symmetric/none algorithms {weak}. For "
                        f"a WAG issuer the AS holds only public keys; a symmetric alg "
                        f"or 'none' enables classic alg-confusion forgery. This is the "
                        f"single highest-value lead.", {"weak_algs": weak, "all_algs": sorted(algs)}))
    unexpected = sorted(algs - checks.EXPECTED_ASYM - checks.SYMMETRIC_OR_NONE)
    if unexpected:
        res.add(Finding("C10", "unexpected algorithms", "medium", "warn",
                        f"Non-standard signing algorithms advertised: {unexpected}. "
                        f"Worth probing for parser quirks.", {"unexpected": unexpected}))
    if res.role == "authorization-server" and not weak and not unexpected:
        res.add(Finding("C10", "AS token-signing algs", "info", "info",
                        f"The AS signs its own tokens with {sorted(algs)}. This is "
                        f"separate from which algs it accepts on WAG grants "
                        f"(active-only).", {"all_algs": sorted(algs)}))
        return
    if "ES256" not in algs and not weak:
        res.add(Finding("C10", "ES256 not advertised", "low", "info",
                        f"ES256 (the usual WAG default) is not in the advertised "
                        f"set {sorted(algs)}. Not a bug, but a divergence worth noting.",
                        {"all_algs": sorted(algs)}))
    if not weak and not unexpected and "ES256" in algs:
        res.add(Finding("C10", "algorithm allow-list looks sane", "high", "pass",
                        f"Advertised algs are asymmetric and include ES256: {sorted(algs)}",
                        {"all_algs": sorted(algs)}))


def _check_grant_types(res: ScanResult, d: dict[str, Any]) -> None:
    gts = d.get("grant_types_supported")
    jwt_bearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
    if isinstance(gts, list) and jwt_bearer in gts:
        res.add(Finding("C1", "jwt-bearer grant advertised", "info", "info",
                        "Server advertises the jwt-bearer grant type (WAG rides on "
                        "it). typ-confusion (C1) is an active-only confirm.",
                        {"grant_types": gts}))
    elif gts is not None:
        res.add(Finding("C1", "jwt-bearer grant not advertised", "info", "info",
                        f"grant_types_supported does not list jwt-bearer: {gts}. May "
                        f"still accept WAG via a profile; confirm actively.",
                        {"grant_types": gts}))


def _check_as_endpoints(res: ScanResult, d: dict[str, Any]) -> None:
    """Authorization-server facts that locate where authorized active testing goes."""
    te = d.get("token_endpoint")
    iss_host = _parse(str(d.get("issuer", ""))).hostname or ""
    te_host = _parse(str(te or "")).hostname or ""
    if te:
        note = "" if te_host == iss_host else f" (different host from issuer {iss_host})"
        res.add(Finding("C9", "token endpoint", "info", "info",
                        f"Grants are redeemed at {te}{note}. This is the target for "
                        f"any authorized active test.", {"token_endpoint": te}))
    methods = d.get("token_endpoint_auth_methods_supported")
    if methods is not None and not isinstance(methods, list):
        res.add(_malformed("token_endpoint_auth_methods_supported", methods, "a list of strings"))
        return
    if methods and "none" in methods:
        res.add(Finding("C6", "public clients accepted", "info", "info",
                        "token_endpoint_auth_methods_supported includes 'none'. "
                        "Expected for WAG (no client auth by design), and it means a "
                        "stolen grant needs nothing else to redeem: the C6 bearer "
                        "window is bounded only by grant lifetime and aud.",
                        {"methods": methods}))


def _check_resource_binding(res: ScanResult, d: dict[str, Any]) -> None:
    # RFC 8707 resource indicators are rarely surfaced in discovery; treat C7 as
    # active-to-confirm with any passive hint we can see.
    hint = d.get("resource_indicators_supported") or d.get("resource_parameter_supported")
    if hint:
        res.add(Finding("C7", "resource indicators advertised", "high", "pass",
                        "Server advertises resource-indicator support; confirm the "
                        "issued token's aud is actually bound to the requested "
                        "resource (active).", {}))
    else:
        res.add(Finding("C7", "resource binding unknown", "high", "needs-active",
                        "No resource-indicator support advertised. Whether the access "
                        "token is bound to a resource (so a token for RS-A cannot be "
                        "replayed at RS-B) must be confirmed actively.", {}))


def _check_jwks(res: ScanResult, d: dict[str, Any]) -> None:
    jwks_uri = d.get("jwks_uri")
    if not jwks_uri:
        if res.role == "authorization-server":
            res.add(Finding("C10", "AS publishes no JWKS", "info", "info",
                            "No jwks_uri (optional in RFC 8414). The AS likely issues "
                            "opaque access tokens. Irrelevant to WAG grant "
                            "verification, which uses the issuer's keys.", {}))
        else:
            res.add(Finding("C10", "no jwks_uri", "high", "fail",
                            "Issuer discovery advertises no jwks_uri, so verifiers "
                            "have no published way to pin its keys.", {}))
        return
    if not isinstance(jwks_uri, str):
        res.add(Finding("C10", "malformed jwks_uri", "high", "fail",
                        f"jwks_uri is {jwks_uri!r}, not a URL, so verifiers have no "
                        f"usable way to fetch the issuer's keys.", {"value": repr(jwks_uri)[:200]}))
        return
    res.jwks_url = jwks_uri
    before = len(res.findings)   # findings from here on belong to this JWKS check
    # Flag a JWKS hosted on a different registrable domain than the issuer.
    iss_host = _parse(str(d.get("issuer", ""))).hostname or ""
    jwks_host = _parse(jwks_uri).hostname or ""
    if iss_host and jwks_host and not _same_site(iss_host, jwks_host):
        res.add(Finding("C2", "JWKS on a foreign host", "high", "warn",
                        f"jwks_uri host ({jwks_host}) differs from issuer host "
                        f"({iss_host}). Not always wrong, but a key source off the "
                        f"issuer's domain widens the trust surface.",
                        {"issuer_host": iss_host, "jwks_host": jwks_host}))
    try:
        jwks, _ = _fetch_json(res, jwks_uri)
        res.jwks = jwks
    except FETCH_ERRORS as e:
        why = f"blocked: {e}" if isinstance(e, Blocked) else str(e)
        res.errors.append(f"could not fetch JWKS at {jwks_uri}: {why}")
        if isinstance(e, Blocked):
            # wagyu's own guard refused it: not the target's fault, so report
            # it like other scanner-side failures (status error), not a fail.
            res.add(Finding("C10", "JWKS unreachable", "info", "error",
                            f"jwks_uri {jwks_uri} was blocked by wagyu's SSRF guard "
                            f"({e}), so the JWKS was not checked. For an internal "
                            f"server you are authorized to scan, pass --allow-private.",
                            {"jwks_uri": jwks_uri}))
        else:
            res.add(Finding("C10", "JWKS unreachable", "high", "fail",
                            f"jwks_uri is advertised but not fetchable: {why}",
                            {"jwks_uri": jwks_uri}))
        return

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        res.add(Finding("C10", "empty JWKS", "high", "fail",
                        "JWKS has no keys.", {"jwks_uri": jwks_uri}))
        return

    multi = len(keys) > 1
    for i, k in enumerate(keys):
        if not isinstance(k, dict):
            res.add(Finding("C10", "malformed JWKS entry", "medium", "warn",
                            f"Key #{i} is {k!r}, not a JSON object. It was skipped.",
                            {"index": i}))
            continue
        kty = k.get("kty")
        kid = k.get("kid")
        if kty == "oct":
            res.add(Finding("C2", "symmetric key in JWKS", "critical", "fail",
                            f"Key #{i} is a symmetric (oct) key in a public JWKS. A "
                            f"shared secret published as a verification key is an "
                            f"alg-confusion forgery primitive.", {"kid": kid}))
        if kty == "RSA" and "n" in k:
            try:
                bits = _rsa_modulus_bits(k["n"]) if isinstance(k["n"], str) else None
            except ValueError:  # bad base64 (binascii.Error is a ValueError)
                bits = None
            if not bits:
                res.add(Finding("C10", "malformed JWKS entry", "medium", "warn",
                                f"Key #{i} has an RSA modulus that cannot be decoded.",
                                {"index": i, "kid": kid}))
            elif bits < 2048:
                res.add(Finding("C10", "weak RSA key", "high", "fail",
                                f"Key #{i} is RSA-{bits} (<2048).", {"kid": kid, "bits": bits}))
        if multi and not kid:
            res.add(Finding("C2", "key without kid in multi-key JWKS", "medium", "warn",
                            f"Key #{i} has no kid though the JWKS has {len(keys)} keys. "
                            f"Ambiguous key selection is a parsing-quirk lead.", {"index": i}))
        alg = k.get("alg")
        if alg is not None and not isinstance(alg, str):
            res.add(Finding("C10", "malformed JWKS entry", "medium", "warn",
                            f"Key #{i} has alg {alg!r}, not a string.", {"index": i, "kid": kid}))
        elif alg in checks.SYMMETRIC_OR_NONE:
            res.add(Finding("C2", "key tagged with weak alg", "high", "warn",
                            f"Key #{i} advertises alg {alg}.", {"kid": kid, "alg": alg}))

    # Judge only what this JWKS check found, not unrelated earlier findings.
    if not any(f.status in ("fail", "warn") for f in res.findings[before:]):
        res.add(Finding("C10", "JWKS looks sane", "high", "pass",
                        f"JWKS reachable with {len(keys)} asymmetric key(s), kids present.",
                        {"jwks_uri": jwks_uri, "key_count": len(keys)}))


# Second-level labels that ccTLDs commonly use as public suffixes (co.uk, com.au,
# ac.jp, ...). Not a full public-suffix list, which would need a dependency, but
# it stops issuer.co.uk and keys.co.uk from counting as one site.
_SECOND_LEVEL_SUFFIXES = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "gob", "mil"}


def _site(host: str) -> list[str]:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL_SUFFIXES:
        return labels[-3:]
    return labels[-2:]


def _same_site(a: str, b: str) -> bool:
    """Approximate registrable-domain compare (see _SECOND_LEVEL_SUFFIXES)."""
    return _site(a) == _site(b)


def _note_active_only(res: ScanResult) -> None:
    # Only a real verdict covers a check. Info lines (e.g. 'token endpoint')
    # share a check id but say nothing about whether it holds, so they must not
    # hide an untested active-only check.
    covered = {f.check_id for f in res.findings if f.status in ("fail", "warn", "needs-active", "pass")}
    for c in checks.CATALOG:
        if c.active and not c.passive and c.id not in covered:
            res.add(Finding(c.id, f"{c.name} (active-only)", c.severity, "needs-active",
                            f"Cannot be judged passively. {c.what} Flagged for "
                            f"authorized active testing.", {}))
