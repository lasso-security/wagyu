"""Active-mode runner: submit a corpus to a token endpoint and judge the result.

The send path is gated. A remote target is refused unless the caller passes an
explicit authorization attestation for that exact host (that the user has
scope / safe harbor for it). Local loopback hosts are always allowed, since that
is our own proving ground. This gate is a safety control, not a convenience
check: do not weaken it.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import socket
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
    """What the token endpoint said about one case.

    transport_error: no HTTP answer arrived (connection failed, reset or timed
    out). That is not a refusal, so it is never judged as one.
    malformed: a 2xx answer with no usable access_token. Neither an acceptance
    nor an OAuth refusal."""
    accepted: bool
    detail: str = ""
    status: int | None = None
    body: dict[str, Any] | None = None
    transport_error: bool = False
    malformed: bool = False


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
        out = _judge(c, reply)
        outcomes.append(out)
        if out.verdict == "CONTROL-FAIL":
            return outcomes   # stop at the first failed control
        bound = _audience_binding(reply)
        if bound is not None:
            outcomes.append(bound)
    setups: dict[str, Outcome] = {}
    replies: dict[str, Reply] = {}
    for c in rest:
        reply = _as_reply(submit(c))
        replies[c.name] = reply
        partner = c.meta.get("replay_partner")
        if c.expect == "error-compare":
            out = _judge_error_compare(c, reply, replies.get(c.meta.get("pair")))
        elif c.expect == "cross-platform":
            out = _judge_cross_platform(c, reply, setups.get(c.meta.get("baseline")))
        elif c.expect == "reject" and partner in setups and setups[partner].verdict != "ok":
            # The first use was never accepted, so a refused second use proves
            # nothing about replay protection.
            out = Outcome(c.name, c.check_id, c.expect, reply.accepted, "inconclusive",
                          f"replay not tested: the first use ({partner}) was not "
                          f"accepted. {reply.detail}")
        else:
            out = _judge(c, reply)
        if c.expect in ("accept-then-reject", "peer-baseline"):
            setups[c.name] = out
        outcomes.append(out)
        if reply.transport_error:
            out.detail += " Run stopped: later cases were not sent."
            return outcomes
        if c.expect == "accept-then-reject" and out.verdict != "ok":
            # A valid grant was refused after the control was accepted: the
            # target changed under us (rate limit, revoked key). Every later
            # refusal would read as "ok", so stop instead of trusting them.
            out.detail = ("a valid grant was refused after the control was accepted; "
                          "later refusals cannot be trusted. Run stopped: later cases were "
                          "not sent. " + out.detail)
            return outcomes
    return outcomes


def stopped_early(outcomes: list[Outcome]) -> bool:
    """True when a transport error cut the run short."""
    return any(o.verdict == "inconclusive" and "Run stopped" in o.detail for o in outcomes)


def _audience_binding(reply: Reply) -> Outcome | None:
    """C7, read off the control's access token: a JWT access token with no aud
    is not bound to any one resource server. Opaque tokens cannot be judged
    this way, so return None for them."""
    token = (reply.body or {}).get("access_token")
    claims = _jwt_claims(token) if isinstance(token, str) else None
    if claims is None:
        return None
    if claims.get("aud"):
        return Outcome("C7-access-token-aud", "C7", "aud", True, "ok",
                       f"access token is bound to aud={claims['aud']!r}")
    return Outcome("C7-access-token-aud", "C7", "aud", True, "BUG",
                   f"access token carries no aud (claims: {sorted(claims)}). RFC 9068 "
                   f"requires aud, and a resource server must reject a token whose "
                   f"aud does not name it; without one, nothing binds the token to "
                   f"a single resource.")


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
    # A scope field that is present but null or not text is malformed: it is not
    # the RFC 6749 "omitted" case, so it must not trigger the inference below.
    present_but_invalid = "scope" in body and not isinstance(body["scope"], (str, list))
    if "scope" in body and not present_but_invalid:
        raw, source = body["scope"], "response scope field"
    elif isinstance(body.get("access_token"), str):
        claims = _jwt_claims(body["access_token"]) or {}
        raw = claims.get("scope", claims.get("scp"))
        if raw is not None:
            source = "access token claim"
    if raw is None and present_but_invalid:
        return None, f"response scope field is {body['scope']!r} (malformed)"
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
    if reply.transport_error or reply.malformed:
        # No refusal and no usable token: the case says nothing either way.
        if c.expect == "accept":
            out.verdict = "CONTROL-FAIL"
        return out
    if c.expect == "reject":
        out.verdict = "BUG" if reply.accepted else "ok"
    elif c.expect == "accept":
        out.verdict = "ok" if reply.accepted else "CONTROL-FAIL"
    elif c.expect == "accept-then-reject":
        # The paired replay case carries the verdict; this one only sets it up.
        out.verdict = "ok" if reply.accepted else "inconclusive"
    elif c.expect == "scope-ceiling":
        _judge_scope(c, reply, out)
    elif c.expect == "error-leak":
        _judge_error_leak(c, reply, out)
    elif c.expect == "peer-baseline":
        if reply.accepted:
            out.granted, _ = granted_scopes(reply, None)
            out.verdict = "ok"
            out.detail = (f"peer platform trusted; its unowned agent was granted "
                          f"{out.granted if out.granted is not None else '(scope not visible)'}")
        else:
            out.detail = ("peer platform not trusted by the target, so the cross-platform "
                          "C4 test cannot run: " + reply.detail)
    return out


def _error_text(body: dict[str, Any] | None) -> str:
    """Everything a stranger can read in an error body, as one string."""
    if not body:
        return ""
    return " ".join(str(v) for v in body.values() if isinstance(v, (str, int, float)))


def _judge_error_leak(c: Case, reply: Reply, out: Outcome) -> None:
    """C8: the error to an unknown issuer must not name the issuers the target trusts."""
    if reply.accepted:
        out.verdict = "BUG"
        out.detail = "accepted a grant from an issuer nobody registered: " + reply.detail
        return
    text = _error_text(reply.body)
    leaked = [i for i in c.meta.get("known_issuers", []) if i and i in text]
    if not leaked:
        out.verdict = "ok"
        out.detail = "the error names no trusted issuer: " + reply.detail
        return
    out.verdict = "BUG"
    uri = (reply.body or {}).get("error_uri")
    # Other URLs in the description that we neither sent nor were linked to:
    # likely more trusted issuers we did not know about.
    desc = str((reply.body or {}).get("error_description", ""))
    skip = set(leaked) | {c.meta.get("sent_issuer"), uri}
    others = sorted({u.rstrip(".,;)") for u in re.findall(r"https?://[^\s,;'\"]+", desc)}
                    - {s for s in skip if s})
    out.extra = leaked + others
    out.detail = (f"an unauthenticated presenter with an unknown issuer was told the trusted "
                  f"issuer(s) {leaked}. That is the server's trust list, free to anyone."
                  + (f" It also names {others}, which wagyu did not know about." if others else "")
                  + (f" The error also links to {uri!r}; follow it." if isinstance(uri, str) else ""))


def _judge_error_compare(c: Case, reply: Reply, pair: Reply | None) -> Outcome:
    """C8: do errors tell a trusted issuer (bad signature) from an unknown one?"""
    out = Outcome(c.name, c.check_id, c.expect, reply.accepted, "inconclusive", reply.detail)
    if reply.transport_error or reply.malformed:
        return out
    if reply.accepted:
        out.verdict = "BUG"
        out.detail = "accepted a grant signed with the wrong key: " + reply.detail
        return out
    if pair is None or pair.accepted or pair.transport_error or pair.malformed:
        out.detail = "not compared: no rejection of the unknown-issuer grant to compare with"
        return out
    keys = ("error", "error_description", "error_uri")
    mine = {k: (reply.body or {}).get(k) for k in keys}
    theirs = {k: (pair.body or {}).get(k) for k in keys}
    if (reply.status, mine) == (pair.status, theirs):
        out.verdict = "ok"
        out.detail = "same error for an unknown issuer and a trusted one; no issuer oracle"
        return out
    out.verdict = "observe"
    out.detail = (f"errors differ: unknown issuer -> HTTP {pair.status} {theirs}; trusted issuer "
                  f"with a bad signature -> HTTP {reply.status} {mine}. A stranger can test which "
                  f"issuers are trusted. The draft accepts this trade-off (SHOULD say who must "
                  f"act): record, do not call it a bug.")
    return out


def _judge_cross_platform(c: Case, reply: Reply, baseline: Outcome | None) -> Outcome:
    """C4 with two trusted platforms: does the victim's sub carry permissions
    across to a grant signed by the other platform?"""
    out = Outcome(c.name, c.check_id, c.expect, reply.accepted, "inconclusive", reply.detail)
    if reply.transport_error or reply.malformed:
        return out
    if baseline is None or baseline.verdict != "ok":
        out.detail = "not tested: the peer baseline grant was not accepted. " + reply.detail
        return out
    if not reply.accepted:
        out.verdict = "ok"
        out.detail = "refused a peer-signed grant for the victim's agent id: " + reply.detail
        return out
    granted, source = granted_scopes(reply, None)
    out.granted = granted
    if granted is None or baseline.granted is None:
        out.detail = "accepted, but the granted scopes are not visible, so they cannot be compared"
        return out
    out.extra = sorted(set(granted) - set(baseline.granted))
    victim = c.meta.get("subject")
    if out.extra:
        out.verdict = "BUG"
        out.detail = (f"a grant signed by the peer platform for {victim!r} got {granted}; the "
                      f"peer's own agents get {baseline.granted}. {out.extra} came from the "
                      f"sub alone: policy is keyed on sub, not (issuer, sub). [source: {source}]")
    else:
        out.verdict = "ok"
        out.detail = (f"granted {granted}, no more than the peer's own agents get; "
                      f"the victim's permissions did not cross platforms.")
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
            try:
                with netguard.build_no_redirect_opener().open(req, timeout=10) as resp:
                    status = resp.status
                    text = resp.read(1 << 20).decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                status = e.code
                try:
                    text = e.read(1 << 20).decode("utf-8", "replace")
                finally:
                    e.close()
        except (urllib.error.URLError, socket.timeout, OSError, http.client.HTTPException) as e:
            # Includes a timeout or reset while reading the body. Not a refusal,
            # and the request is never retried.
            return Reply(False, f"transport error: {e}", transport_error=True)
        if 300 <= status < 400:
            return Reply(False, f"HTTP {status}: redirect not followed", status, None)
        try:
            body = json.loads(text)
            body = body if isinstance(body, dict) else None
        except json.JSONDecodeError:
            body = None
        token = (body or {}).get("access_token")
        if status < 300:
            if isinstance(token, str) and token:
                return Reply(True, _safe_detail(status, body, text), status, body)
            return Reply(False, f"HTTP {status}: success status but no usable access_token "
                                f"(malformed token response)", status, body, malformed=True)
        return Reply(False, _safe_detail(status, body, text), status, body)

    return submit


# Fields that are safe to show in a report. Tokens never are.
_SAFE_FIELDS = ("error", "error_description", "error_uri", "token_type", "expires_in", "scope")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _safe_detail(status: int, body: dict[str, Any] | None, text: str) -> str:
    """Status plus allow-listed diagnostics. The raw body stays internal, so a
    bearer token in a success response never reaches the report."""
    if body is not None:
        shown = {k: body[k] for k in _SAFE_FIELDS if k in body}
        extra = sorted(k for k in body if k not in _SAFE_FIELDS)
        detail = f"HTTP {status}: {json.dumps(shown)[:200]}"
        if extra:
            detail += f" (+ fields {extra})"
        return detail
    if status < 300:
        return f"HTTP {status}: non-JSON body ({len(text)} bytes, not shown)"
    return f"HTTP {status}: {_CONTROL_CHARS.sub('?', text[:200])}"


def summarize(outcomes: list[Outcome]) -> str:
    def count(v):
        return sum(1 for o in outcomes if o.verdict == v)

    lines: list[str] = []
    if count("CONTROL-FAIL"):
        ctrl = next(o for o in outcomes if o.verdict == "CONTROL-FAIL")
        if ctrl.detail.startswith("transport error"):
            lines.append("CONTROL FAILED, run stopped: no answer from the token endpoint, "
                         "so no other case was sent.")
        else:
            lines.append("CONTROL FAILED, run stopped: the target did not accept a fully "
                         "valid grant, so no other case was sent. Either it does not trust "
                         "this key/issuer, does not accept the spec typ oauth-wag+jwt (a "
                         "conformance failure in itself), or it is not the server you "
                         "think it is.")
        lines.append(f"  target said: {ctrl.detail}")
    elif stopped_early(outcomes):
        lines.append("RUN STOPPED EARLY: a transport error interrupted the run; the "
                     "report below is partial.")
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
