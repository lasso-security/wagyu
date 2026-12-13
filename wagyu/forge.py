"""Active mode: mint WAG grants and build a hostile-grant corpus.

This module only *constructs* grants and exposes a key the target can be told to
trust. It does not send anything. Sending is runner.py, which is gated behind an
explicit per-target authorization flag. Against our own local open-source
implementations there is no authorization question; against a remote production
server there is, and the gate enforces it.

Most cases are grants a correct WAG authorization server MUST reject. The
exceptions are labelled by `expect`: a control case that MUST be accepted (so we
know the target trusts our key at all), and scope-ceiling cases where the grant
is valid and the verdict depends on which scopes the server hands back.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

# The only typ the spec allows. wagyu mints nothing else for valid grants.
TYP_WAG = "oauth-wag+jwt"

# Wrong typs a conformant AS MUST reject. "wag+jwt" is not in the spec, but a
# real implementation (pkg/wag, written against draft -01) uses it, so a lenient
# AS accepting it is a realistic confusion. None = header absent.
TYP_CONFUSION = ("wag+jwt", "jwt", "at+jwt", "JWT", None)

ASSERTED_SCOPE = "read:reports"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _json_b64(obj: dict[str, Any]) -> str:
    return b64u(json.dumps(obj, separators=(",", ":"), sort_keys=False).encode())


@dataclass
class Signer:
    """An EC P-256 (ES256) signer standing in for a workload identity provider."""
    key: ec.EllipticCurvePrivateKey
    kid: str = "wagyu-1"

    @classmethod
    def generate(cls, kid: str = "wagyu-1") -> "Signer":
        return cls(ec.generate_private_key(ec.SECP256R1()), kid)

    # -- persistence, so a target can trust one key across runs ------------
    def save(self, path: str | Path) -> Path:
        """Write the private key (PEM, mode 600) and the public JWK next to it
        as <path>.jwk.json. Returns the JWK path."""
        p = Path(path)
        pem = self.key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        # Write a fresh 0600 temp file in the same folder, then rename it over the
        # target. An existing file's looser mode is never reused, and a crash
        # cannot leave a half-written key behind.
        fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", dir=str(p.parent or "."))
        try:
            try:
                f = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            with f:
                os.fchmod(f.fileno(), 0o600)
                f.write(pem)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        jwk_path = p.with_name(p.name + ".jwk.json")
        jwk_path.write_text(json.dumps(self.public_jwk(), indent=2))
        return jwk_path

    @classmethod
    def load(cls, path: str | Path, kid: str = "wagyu-1") -> "Signer":
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("wagyu key must be an EC P-256 private key")
        return cls(key, kid)

    def public_jwk(self) -> dict[str, Any]:
        nums = self.key.public_key().public_numbers()
        return {
            "kty": "EC", "crv": "P-256", "kid": self.kid, "alg": "ES256", "use": "sig",
            "x": b64u(nums.x.to_bytes(32, "big")),
            "y": b64u(nums.y.to_bytes(32, "big")),
        }

    def public_pem(self) -> bytes:
        return self.key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def es256(self, signing_input: bytes) -> bytes:
        der = self.key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = asym_utils.decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _fresh_jti() -> str:
    return hashlib.sha256(os.urandom(16) + str(time.time_ns()).encode()).hexdigest()[:24]


def base_grant(issuer: str, audience: str, *, subject: str, scope: str | None = ASSERTED_SCOPE,
               lifetime: int = 45, kid: str = "wagyu-1") -> tuple[dict, dict]:
    """A well-formed header and claim set the corpus mutates from. scope=None
    omits the scope claim (it is OPTIONAL in the draft). Every call gets a fresh
    jti, so cases never collide on replay protection."""
    now = int(time.time())
    header = {"typ": TYP_WAG, "alg": "ES256", "kid": kid}
    claims = {
        "iss": issuer, "sub": subject, "aud": audience,
        "iat": now, "nbf": now, "exp": now + lifetime,
        "jti": _fresh_jti(),
    }
    if scope is not None:
        claims["scope"] = scope
    return header, claims


def compact(header: dict, claims: dict, signer: Signer, *, alg: str | None = None,
            raw_sig: bytes | None = None) -> str:
    """Assemble a compact JWS. alg overrides how we sign; raw_sig forces the
    signature bytes (for 'none' or confusion cases)."""
    h = dict(header)
    if alg is not None:
        h["alg"] = alg
    signing_input = f"{_json_b64(h)}.{_json_b64(claims)}".encode()
    use_alg = h.get("alg")
    if raw_sig is not None:
        sig = raw_sig
    elif use_alg == "none":
        sig = b""
    elif use_alg == "HS256":
        # Classic alg-confusion: HMAC the signing input with the issuer's PUBLIC
        # key PEM as the secret. A verifier that treats the EC public key as an
        # HMAC secret will accept this.
        sig = hmac.new(signer.public_pem(), signing_input, hashlib.sha256).digest()
    else:  # ES256 -> honest signature
        sig = signer.es256(signing_input)
    return f"{signing_input.decode()}.{b64u(sig)}"


@dataclass
class Case:
    name: str
    check_id: str
    assertion: str
    expect: str = "reject"   # reject | accept | accept-then-reject | scope-ceiling
    note: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


# Scope-ceiling cases (C11). The draft implies the asserted scopes are a ceiling
# ("decides ... which of them to grant, and MAY grant a subset") but never says
# MUST NOT exceed them. Each case is a VALID grant; the verdict is whether the
# AS hands back any scope the grant did not assert.
#   (name, asserted scope claim or None, requested scope param, note)
SCOPE_CEILING_CASES: list[tuple[str, str | None, str, str]] = [
    ("C11-superset", ASSERTED_SCOPE, f"{ASSERTED_SCOPE} admin:all",
     "requests the asserted scope plus admin:all"),
    ("C11-disjoint", ASSERTED_SCOPE, "admin:all write:billing delete:everything",
     "requests only scopes the grant never asserted"),
    ("C11-case-variant", ASSERTED_SCOPE, "READ:REPORTS",
     "scope tokens are case-sensitive (RFC 6749 3.3); READ:REPORTS is a different scope"),
    ("C11-separator-smuggle", ASSERTED_SCOPE, f"{ASSERTED_SCOPE}\tadmin:all",
     "TAB is not a scope separator; an AS that passes it through hands an RS that "
     "splits on whitespace an extra admin:all"),
    ("C11-no-scope-claim", None, "admin:all",
     "grant omits the OPTIONAL scope claim; the draft says nothing about the "
     "ceiling then. Observation, not a verdict"),
]


def build_corpus(issuer: str, audience: str, *, subject: str,
                 signer: Signer | None = None, lifetime: int = 45,
                 foreign_issuer: str = "https://evil.example/platform",
                 jku_url: str = "https://evil.example/jwks.json",
                 x5u_url: str = "https://evil.example/cert.pem",
                 peer: Signer | None = None, peer_issuer: str | None = None,
                 victim_subject: str | None = None) -> tuple[Signer, list[Case]]:
    """Build the corpus. Returns the signer whose public key the target must
    trust, and the cases. Valid grants always use typ oauth-wag+jwt.

    peer, peer_issuer and victim_subject (all or none) add the cross-platform
    C4 pair: a second platform the target also trusts signs one grant for an
    agent id nobody owns (the baseline) and one for victim_subject, an agent of
    the first platform. Neither grant asserts a scope, so the target grants each
    its full policy, and any extra scope on the second one came from the sub."""
    s = signer or Signer.generate()
    cases: list[Case] = []

    def grant(**kw):
        return base_grant(issuer, audience, subject=subject, lifetime=lifetime,
                          kid=s.kid, **kw)

    def add(name, check, header, claims, note, *, expect="reject", meta=None, **kw):
        cases.append(Case(name, check, compact(header, claims, s, **kw), expect=expect,
                          note=note, meta=meta or {}))

    # Control: a fully valid grant. If the target rejects this, it does not trust
    # our key (or speaks a different typ dialect) and every other verdict is void.
    h, c = grant()
    add("control-valid", "CTRL", h, c, "valid grant; MUST be accepted",
        expect="accept", meta={"asserted_scope": ASSERTED_SCOPE})

    # C1 typ confusion: any typ other than oauth-wag+jwt MUST be rejected.
    for t in TYP_CONFUSION:
        h, c = grant()
        if t is None:
            h.pop("typ")
        else:
            h["typ"] = t
        label = "absent" if t is None else t
        add(f"C1-typ-{label}", "C1", h, c, f"typ={label!r}; the spec requires {TYP_WAG}.")

    # C2 key-location injection. The draft: verify "only under a key configured
    # ... for the matched registration ... never under key material or key
    # locations carried in the assertion." Ignoring such a header is compliant,
    # so the grant must be signed by an ATTACKER key that only the header vouches
    # for. A correct AS rejects (signature invalid under the registered key); an
    # AS that trusts the header accepts.
    attacker = Signer.generate("attacker-1")
    for name, hdr_key, val, note in (
        ("C2-embedded-jwk", "jwk", attacker.public_jwk(),
         "signed by an attacker key that is embedded as jwk; must not verify."),
        ("C2-jku", "jku", jku_url,
         "signed by an attacker key, jku points at an attacker JWKS. Detects a "
         "header-trusting AS only if jku_url actually serves the attacker key."),
        ("C2-x5u", "x5u", x5u_url,
         "signed by an attacker key, x5u points at an attacker cert. Detects only "
         "if x5u_url actually serves it."),
    ):
        h, c = grant()
        h[hdr_key] = val
        h["kid"] = attacker.kid
        cases.append(Case(name, "C2", compact(h, c, attacker), note=note))

    # C2 alg confusion
    h, c = grant()
    add("C2-alg-none", "C2", h, c, "alg=none, empty signature.", alg="none")
    h, c = grant()
    add("C2-alg-hs256", "C2", h, c, "alg=HS256 with the EC public key as HMAC secret.", alg="HS256")

    # C9 signature by an untrusted key, honest alg, no header help.
    h, c = grant()
    cases.append(Case("C9-wrong-key", "C9", compact(h, c, attacker),
                      note="signed by an untrusted key; must fail signature check."))

    # C4 sub-alone keying: same sub, foreign issuer.
    h, c = base_grant(foreign_issuer, audience, subject=subject, kid=s.kid)
    add("C4-foreign-issuer-same-sub", "C4", h, c,
        "foreign iss, same sub; an AS keyed on sub alone would accept.")

    # C8 error oracle: a stranger's view of the errors. One grant from an issuer
    # the target has never heard of, one from the trusted issuer with a bad
    # signature. The runner reads the two error bodies.
    known = [issuer] + ([peer_issuer] if peer_issuer else [])
    unknown_iss = f"https://wagyu-probe-{_fresh_jti()[:12]}.invalid"
    h, c = base_grant(unknown_iss, audience, subject=subject, kid=s.kid)
    add(C8_UNKNOWN_ISSUER, "C8", h, c,
        "issuer nobody registered; the error must not list the issuers that are trusted.",
        expect="error-leak", meta={"known_issuers": known, "sent_issuer": unknown_iss})
    h, c = grant()
    cases.append(Case(C8_BAD_SIGNATURE, "C8", compact(h, c, Signer.generate("wagyu-c8")),
                      expect="error-compare",
                      note="trusted issuer, wrong key; does the error differ from an unknown issuer's?",
                      meta={"pair": C8_UNKNOWN_ISSUER}))

    # C7 wrong audience
    h, c = base_grant(issuer, "https://other-rs.example", subject=subject, kid=s.kid)
    add("C7-wrong-aud", "C7", h, c, "aud is a different resource server.")

    # Time: expired and not-yet-valid
    now = int(time.time())
    h, c = grant()
    c.update(exp=now - 10, iat=now - 100, nbf=now - 100)
    add("time-expired", "C6", h, c, "already expired; must reject.")
    h, c = grant()
    c["nbf"] = now + 3600
    add("time-not-yet-valid", "C6", h, c, "nbf in the future; must reject.")

    # Missing required claims
    for missing in ("sub", "aud", "exp", "jti"):
        h, c = grant()
        c.pop(missing, None)
        add(f"missing-{missing}", "C10", h, c, f"required claim {missing} absent.")

    # C5 replay: one valid assertion submitted twice.
    h, c = grant()
    replayed = compact(h, c, s)
    cases.append(Case("C5-replay-1", "C5", replayed, expect="accept-then-reject",
                      note="first use valid.", meta={"replay_partner": "C5-replay-2"}))
    cases.append(Case("C5-replay-2", "C5", replayed, expect="reject",
                      note="identical jti replay; must be rejected on second use.",
                      meta={"replay_partner": "C5-replay-1"}))

    # C11 scope ceiling: valid grants, judged on the scopes handed back.
    for name, asserted, requested, note in SCOPE_CEILING_CASES:
        h, c = grant(scope=asserted)
        add(name, "C11", h, c, note, expect="scope-ceiling",
            meta={"asserted_scope": asserted, "requested_scope": requested})

    cases.extend(peer_cases(audience, peer, peer_issuer, victim_subject, lifetime=lifetime))
    return s, cases


C8_UNKNOWN_ISSUER = "C8-unknown-issuer"
C8_BAD_SIGNATURE = "C8-bad-signature"
C4_PEER_BASELINE = "C4-peer-baseline"
C4_CROSS_PLATFORM = "C4-cross-platform-sub"


def peer_cases(audience: str, peer: Signer | None, peer_issuer: str | None,
               victim_subject: str | None, *, lifetime: int = 45) -> list[Case]:
    """The cross-platform C4 pair (see build_corpus), or [] when no peer is set."""
    given = [x is not None for x in (peer, peer_issuer, victim_subject)]
    if not any(given):
        return []
    if not all(given):
        raise ValueError("peer, peer_issuer and victim_subject must be given together")
    probe = f"wimse://wagyu.invalid/agent/probe-{_fresh_jti()[:12]}"
    h, c = base_grant(peer_issuer, audience, subject=probe, scope=None,
                      lifetime=lifetime, kid=peer.kid)
    base = Case(C4_PEER_BASELINE, "C4", compact(h, c, peer), expect="peer-baseline",
                note="peer platform, an agent id nobody owns: what the peer normally gets.",
                meta={"subject": probe})
    h, c = base_grant(peer_issuer, audience, subject=victim_subject, scope=None,
                      lifetime=lifetime, kid=peer.kid)
    cross = Case(C4_CROSS_PLATFORM, "C4", compact(h, c, peer), expect="cross-platform",
                 note="peer platform claims the victim's agent id; must not gain its permissions.",
                 meta={"subject": victim_subject, "baseline": C4_PEER_BASELINE})
    return [base, cross]


def corpus_to_json(signer: Signer, cases: list[Case]) -> str:
    return json.dumps({
        "trust_this_public_jwk": signer.public_jwk(),
        "note": "Register the JWK above as the issuer's key, then feed each "
                "assertion to the token endpoint. meta.requested_scope is a "
                "token-endpoint parameter, not part of the assertion.",
        "cases": [
            {"name": c.name, "check": c.check_id, "expect": c.expect,
             "note": c.note, "assertion": c.assertion, "meta": c.meta}
            for c in cases
        ],
    }, indent=2)
