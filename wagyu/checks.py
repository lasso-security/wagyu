"""The WAG authorization-server check catalog.

Checks are data. Each entry says what it tests, how severe a failure is, and
whether it can be observed passively (from public metadata) or only confirmed
actively (by sending a crafted grant). Passive mode runs the passive checks and
lists the active-only ones as "flagged for authorized testing".

Source of truth for the checklist: ../../CLAUDE.md and ../../notes/flow-map.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field


# Severity ranks (higher = worse), used to order a report.
SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Check:
    id: str              # checklist number, e.g. "C2"
    name: str            # short name
    severity: str        # critical|high|medium|low|info (severity if it FAILS)
    passive: bool        # observable from public metadata alone
    active: bool         # confirmable only by sending a crafted grant
    what: str            # what "broken" looks like
    refs: list[str] = field(default_factory=list)


# The 10 checklist items, tagged by observability. Several are both: a passive
# signal hints at the weakness, and an active test confirms it.
CATALOG: list[Check] = [
    Check(
        "C1", "typ confusion", "high", passive=False, active=True,
        what="AS accepts a JWT whose typ is not oauth-wag+jwt (or reuses the "
             "type for another purpose).",
        refs=["draft typ requirement", "issue #32 WAG vs WIT typing"],
    ),
    Check(
        "C2", "key-location injection", "critical", passive=True, active=True,
        what="AS honors key material/location from the assertion header "
             "(jwk/jku/x5u/x5c) or an attacker-chosen kid fetch, instead of "
             "keys pinned to the registered issuer. Passive signal: JWKS/discovery "
             "hygiene and whether the issuer pins its keys.",
        refs=["RFC 8725 3.8"],
    ),
    Check(
        "C3", "registration-matching ambiguity", "high", passive=True, active=True,
        what="Shared-issuer tenants separated only by a claim; a missing/coerced "
             "tenant claim or a multi-match is accepted. Passive signal: docs show "
             "one issuer serving many tenants keyed on a single claim.",
    ),
    Check(
        "C4", "sub-alone keying", "high", passive=True, active=True,
        what="Agent identity keyed on sub alone, not (issuer, sub). One platform "
             "can mint another's agent id. Passive signal: subject scheme not "
             "scoped to the issuer/org.",
    ),
    Check(
        "C5", "replay (jti single-use)", "medium", passive=True, active=True,
        what="AS does not track jti, so a captured grant replays until exp. The "
             "draft leaves single-use OPTIONAL. Passive signal: docs/discovery "
             "silent on single-use.",
        refs=["RFC 7523 3"],
    ),
    Check(
        "C6", "bearer theft window", "medium", passive=True, active=False,
        what="No proof-of-possession and no client auth, so a stolen assertion is "
             "valid until exp. Passive signal: grant TTL (longer = worse) and no "
             "advertised sender-constraining.",
    ),
    Check(
        "C7", "aud / resource binding", "high", passive=True, active=True,
        what="Issued access token not bound to the requested resource, so a token "
             "for RS-A works at RS-B. Passive signal: no resource-indicator "
             "(RFC 8707) support advertised.",
        refs=["RFC 8707"],
    ),
    Check(
        "C8", "error oracle", "low", passive=False, active=True,
        what="Error responses distinguish unknown-issuer from bad-signature etc., "
             "letting an attacker enumerate trusted issuers/tenants.",
    ),
    Check(
        "C9", "signature-verification order", "high", passive=False, active=True,
        what="AS decides anything but registration lookup on unverified claims "
             "(must verify signature before any other decision).",
    ),
    Check(
        "C10", "trust-anchor / crypto posture", "high", passive=True, active=False,
        what="Weak algorithm allow-list (symmetric HS*, 'none', RSA<2048), http "
             "issuer, unreachable/foreign JWKS. Passive signal: discovery alg "
             "advertisement and JWKS contents.",
        refs=["RFC 8725"],
    ),
    Check(
        "C11", "scope ceiling", "high", passive=True, active=True,
        what="AS grants scopes the WIP never asserted (superset, disjoint, case "
             "variant, or a non-space separator smuggled through). The draft "
             "implies the asserted scopes are a ceiling ('which of them to grant, "
             "and MAY grant a subset') but never says MUST NOT exceed them. "
             "Passive signal: a broad privileged scope surface in PRM.",
        refs=["draft scope claim (line 195) vs line 240", "RFC 6749 3.3"],
    ),
]

BY_ID = {c.id: c for c in CATALOG}


# Weak / dangerous signature algorithms for a WAG issuer. WAG grants are
# asymmetric (the AS holds only public keys); a symmetric alg or "none" is a
# red flag because it enables classic alg-confusion / forgery.
SYMMETRIC_OR_NONE = {"none", "HS256", "HS384", "HS512"}
# Expected asymmetric algs for WAG (ES256 is the usual default).
EXPECTED_ASYM = {"ES256", "ES384", "ES512", "EdDSA", "RS256", "PS256"}
