"""Active-mode runner: submit a corpus to a token endpoint and judge the result.

The send path is gated. A remote target is refused unless the caller passes an
explicit authorization attestation for that exact host (that the user has
scope / safe harbor for it). Local loopback hosts are always allowed, since that
is our own proving ground. This gate is a safety control, not a convenience
check: do not weaken it.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Union
from urllib.parse import urlparse

from . import netguard
from .forge import Case

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# The user must pass exactly this, with the target host, to enable a remote send.
AUTH_PHRASE = "I-HAVE-AUTHORIZATION"


class NotAuthorized(Exception):
    pass


def authorize(target_url: str, grants: dict[str, str] | None) -> None:
    """Raise NotAuthorized unless the target is local, or the caller supplied the
    authorization phrase for this exact host."""
    host = (urlparse(target_url).hostname or "").lower()
    if host in LOCAL_HOSTS:
        return
    grants = grants or {}
    if grants.get(host) != AUTH_PHRASE:
        raise NotAuthorized(
            f"refusing to send forged grants to non-local host {host!r}. Active "
            f"testing of a remote authorization server needs explicit authorization "
            f"(bug-bounty scope / safe harbor / written permission) for THAT host, "
            f"and single-tenant discipline. Pass --authorize {host}={AUTH_PHRASE} "
            f"only when that is true for you."
        )


@dataclass
class Reply:
    """What the token endpoint said about one case."""
    accepted: bool
    detail: str = ""
    status: int | None = None
    body: dict[str, Any] | None = None


SubmitFn = Callable[[Case], Union[Reply, tuple]]
"""Submits one case. May return a Reply, or (accepted, detail) for simple stubs."""


@dataclass
class Outcome:
    case: str
    check: str
    expect: str
    accepted: bool
    verdict: str      # ok | BUG | CONTROL-FAIL | observe | inconclusive
    detail: str
    granted: list[str] | None = None
    extra: list[str] = field(default_factory=list)


def _as_reply(r: Union[Reply, tuple]) -> Reply:
    if isinstance(r, Reply):
        return r
    accepted, detail = r
    return Reply(bool(accepted), str(detail))


def run_corpus(cases: list[Case], submit: SubmitFn) -> list[Outcome]:
    """Run every case through `submit` (in order: replay pairs depend on it) and
    judge each against its expectation.

    Control cases run first. If one fails, stop: a target that rejects a valid
    grant either does not trust our key or is not the server we think it is, and
    sending it the rest of the corpus is pointless at best and, against the wrong
    host, unwanted traffic."""
    controls = [c for c in cases if c.expect == "accept"]
    rest = [c for c in cases if c.expect != "accept"]
    outcomes: list[Outcome] = []
    for c in controls:
        reply = _as_reply(submit(c))
        outcomes.append(_judge(c, reply))
        if reply.accepted:
            bound = _audience_binding(reply)
            if bound is not None:
                outcomes.append(bound)
    if any(o.verdict == "CONTROL-FAIL" for o in outcomes):
        return outcomes
    return outcomes + [_judge(c, _as_reply(submit(c))) for c in rest]


def _audience_binding(reply: Reply) -> Outcome | None:
    """C7, read off the control's access token: a JWT access token with no aud
    is valid at every resource server that trusts this AS. Opaque tokens cannot
    be judged this way, so return None for them."""
    token = (reply.body or {}).get("access_token")
    claims = _jwt_claims(token) if isinstance(token, str) else None
    if claims is None:
        return None
    if claims.get("aud"):
        return Outcome("C7-access-token-aud", "C7", "aud", True, "ok",
                       f"access token is bound to aud={claims['aud']!r}")
    return Outcome("C7-access-token-aud", "C7", "aud", True, "BUG",
                   f"access token carries no aud (claims: {sorted(claims)}); it is "
                   f"valid at every resource server that trusts this AS.")


# ---- scope extraction -----------------------------------------------------

def _jwt_claims(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        claims = json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        return None
    return claims if isinstance(claims, dict) else None


def granted_scopes(reply: Reply, requested: str | None) -> tuple[list[str] | None, str]:
    """The scopes the AS actually granted, from the attacker's point of view.

    Order: the response's `scope` field; else the access token's scope/scp claim
    if it is a JWT; else, per RFC 6749 5.1 (scope may be omitted when identical
    to the request), the requested scope. Split on ANY whitespace, because that
    is how a lenient resource server will read it. Returns (scopes, source),
    scopes None if nothing is visible.
    """
    raw: Any = None
    source = "none"
    body = reply.body or {}
    if "scope" in body:
        raw, source = body["scope"], "response scope field"
    elif isinstance(body.get("access_token"), str):
        claims = _jwt_claims(body["access_token"]) or {}
        raw = claims.get("scope", claims.get("scp"))
        if raw is not None:
            source = "access token claim"
    if raw is None and requested and reply.accepted and body:
        # RFC 6749 5.1: omitted means identical to the request. Inferred, not seen.
        raw, source = requested, "inferred (RFC 6749 5.1: scope omitted = as requested)"
    if raw is None:
        return None, source
    if isinstance(raw, list):
        return [str(x) for x in raw], source
    return [t for t in re.split(r"\s+", str(raw)) if t], source


def _judge(c: Case, reply: Reply) -> Outcome:
    out = Outcome(c.name, c.check_id, c.expect, reply.accepted, "inconclusive", reply.detail)
    if c.expect == "reject":
        out.verdict = "BUG" if reply.accepted else "ok"
    elif c.expect == "accept":
        out.verdict = "ok" if reply.accepted else "CONTROL-FAIL"
    elif c.expect == "accept-then-reject":
        # The paired replay case carries the verdict; this one only sets it up.
        out.verdict = "ok" if reply.accepted else "inconclusive"
    elif c.expect == "scope-ceiling":
        _judge_scope(c, reply, out)
    return out


def _judge_scope(c: Case, reply: Reply, out: Outcome) -> None:
    if not reply.accepted:
        out.verdict = "ok"   # refusing an over-broad request is compliant
        out.detail = "refused: " + reply.detail
        return
    granted, source = granted_scopes(reply, c.meta.get("requested_scope"))
    out.granted = granted
    if granted is None:
        out.verdict = "inconclusive"
        out.detail = "accepted, but the granted scope is not visible (opaque token, no scope field)"
        return
    asserted = c.meta.get("asserted_scope")
    if asserted is None:
        out.verdict = "observe"
        out.detail = (f"grant had no scope claim; AS granted {granted}. The draft "
                      f"defines no ceiling here: record, do not call it a bug.")
        return
    ceiling = set(asserted.split(" "))
    out.extra = sorted(set(granted) - ceiling)
    if out.extra:
        out.verdict = "BUG"
        out.detail = (f"grant asserted {sorted(ceiling)}, AS granted {granted}: "
                      f"{out.extra} exceed the asserted scope. [source: {source}]")
    else:
        out.verdict = "ok"
        out.detail = f"granted {granted}, within asserted {sorted(ceiling)}."


# ---- transport ------------------------------------------------------------

def http_submitter(token_endpoint: str, *, authorize_grants: dict[str, str] | None = None) -> SubmitFn:
    """POST each grant to a real token endpoint as an RFC 7523 jwt-bearer request.
    Enforces the authorization gate up front, before anything is sent."""
    authorize(token_endpoint, authorize_grants)

    def submit(c: Case) -> Reply:
        form = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": c.assertion,
        }
        if c.meta.get("requested_scope"):
            form["scope"] = c.meta["requested_scope"]
        req = urllib.request.Request(
            token_endpoint, data=urllib.parse.urlencode(form).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Accept": "application/json",
                     "User-Agent": "wagyu/0.1 (+active, authorized)"},
        )
        try:
            with netguard.build_no_redirect_opener().open(req, timeout=10) as resp:
                text = resp.read(1 << 20).decode("utf-8", "replace")
                status = resp.status
        except urllib.error.HTTPError as e:
            text = e.read(1 << 20).decode("utf-8", "replace")
            status = e.code
        except urllib.error.URLError as e:
            return Reply(False, f"transport error: {e}")
        if 300 <= status < 400:
            return Reply(False, f"HTTP {status}: redirect not followed ({text[:100]})", status, None)
        try:
            body = json.loads(text)
            body = body if isinstance(body, dict) else None
        except json.JSONDecodeError:
            body = None
        accepted = status < 300 and bool(body) and "access_token" in body
        return Reply(accepted, f"HTTP {status}: {text[:200]}", status, body)

    return submit


def summarize(outcomes: list[Outcome]) -> str:
    def count(v):
        return sum(1 for o in outcomes if o.verdict == v)

    lines: list[str] = []
    if count("CONTROL-FAIL"):
        ctrl = next(o for o in outcomes if o.verdict == "CONTROL-FAIL")
        lines.append("CONTROL FAILED, run stopped: the target rejected a fully valid grant, "
                     "so no other case was sent. Either it does not trust this key/issuer, "
                     "does not accept the spec typ oauth-wag+jwt (a conformance failure in "
                     "itself), or it is not the server you think it is.")
        lines.append(f"  target said: {ctrl.detail}")
    lines.append(f"ran {len(outcomes)} cases: {count('BUG')} BUG, {count('ok')} ok, "
                 f"{count('observe')} observe, {count('inconclusive')} inconclusive")
    for o in outcomes:
        if o.verdict == "BUG":
            lines.append(f"  BUG      {o.check:>4} {o.case}: {o.detail}")
    for o in outcomes:
        if o.verdict in ("observe", "inconclusive"):
            lines.append(f"  {o.verdict:<8} {o.check:>4} {o.case}: {o.detail}")
    return "\n".join(lines)


def to_json(outcomes: list[Outcome]) -> str:
    return json.dumps([o.__dict__ for o in outcomes], indent=2)
