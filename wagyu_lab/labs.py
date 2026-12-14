"""The lab catalog: which flaws each lab turns on, where its flag lives, and
what wagyu is expected to report against it."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .as_core import ADMIN_BOT, REPORTER, Registration
from .state import LabState

PLATFORM = "https://platform.example"
EVIL_PLATFORM = "https://evil-platform.example"
STAGING_PLATFORM = "https://staging-platform.example"

READ = "read:reports"
ADMIN = "admin:all"


@dataclass(frozen=True)
class Lab:
    name: str
    flaws: frozenset
    title: str
    flag_at: Optional[str]  # "admin", "billing", "token-response", "jwks" or None
    expect_bugs: frozenset
    expect_observe: frozenset
    expect_passive: frozenset  # of (check, finding title)
    wagyu_detects: bool = True
    gap: str = ""


def _lab(name, flaws, title, flag_at, bugs=(), observe=(), passive=(), **kw) -> Lab:
    return Lab(name, frozenset(flaws), title, flag_at, frozenset(bugs),
               frozenset(observe), frozenset(passive), **kw)


_C1_TYPS = ("C1-typ-wag+jwt", "C1-typ-jwt", "C1-typ-at+jwt", "C1-typ-JWT", "C1-typ-absent")

LABS: Dict[str, Lab] = {lab.name: lab for lab in (
    _lab("secure", (), "Secure baseline: a correct WAG authorization server", None),
    _lab("scope-echo", ("scope_echo",), "Scope echo: the requested scope is granted as-is",
         "admin",
         bugs=("C11-superset", "C11-disjoint", "C11-case-variant", "C11-separator-smuggle"),
         observe=("C11-no-scope-claim",)),
    _lab("scope-split", ("scope_prefix_check",),
         "Scope split: a prefix check and a whitespace-splitting resource", "admin",
         bugs=("C11-separator-smuggle",)),
    _lab("no-aud", ("no_aud",), "No audience: access tokens work at any resource", "billing",
         bugs=("C7-access-token-aud",)),
    _lab("header-key", ("header_key",), "Header key: the AS trusts a jwk in the assertion",
         "admin", bugs=("C2-embedded-jwk",)),
    _lab("alg-confusion", ("alg_confusion",), "Algorithm confusion: alg none and HS256 accepted",
         "admin", bugs=("C2-alg-none", "C2-alg-hs256")),
    _lab("lenient-typ", ("lenient_typ",), "Lenient typ: any signed JWT is accepted as a grant",
         "admin", bugs=_C1_TYPS),
    _lab("replay", ("no_replay",), "Replay: a grant can be redeemed more than once",
         "token-response", bugs=("C5-replay-2",)),
    _lab("sub-alone", ("sub_alone",), "Sub alone: agent policy keyed on sub without the issuer",
         "admin", bugs=("C4-cross-platform-sub",)),
    _lab("error-oracle", ("error_oracle", "default_key"),
         "Error oracle: verbose errors lead to a leaked staging key", "admin",
         bugs=("C8-unknown-issuer",), observe=("C8-bad-signature",)),
    _lab("weak-metadata", ("weak_metadata",),
         "Weak metadata: weak algorithms and a symmetric key published", "jwks",
         passive=(("C2", "weak signature algorithms advertised"),
                  ("C2", "symmetric key in JWKS"))),
)}


# Labs that also trust EVIL_PLATFORM, so wagyu can run its cross-platform C4 test.
PEER_LABS = frozenset({"secure", "sub-alone"})


def registrations_for(lab: Lab, state: LabState) -> List[Registration]:
    regs = [Registration(PLATFORM, state.platform,
                         {ADMIN_BOT: frozenset({READ, ADMIN}), REPORTER: frozenset({READ})},
                         frozenset({READ}))]
    if lab.name in PEER_LABS:
        # Under sub_alone, a grant for ADMIN_BOT from this issuer picks up
        # platform.example's admin policy. The secure lab trusts it too, so the
        # cross-platform C4 test has a correct server to stay quiet on.
        regs.append(Registration(EVIL_PLATFORM, state.evil_platform, {}, frozenset({READ})))
    if lab.name == "error-oracle":
        # default_key: a staging registration whose default scopes include
        # admin:all, with its private key published in the quickstart docs.
        regs.append(Registration(STAGING_PLATFORM, state.staging, {}, frozenset({READ, ADMIN})))
    return regs
