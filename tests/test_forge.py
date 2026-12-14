"""Tests for the active-mode grant minter and corpus (local only, no network)."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils  # noqa: E402

from wagyu import forge  # noqa: E402


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_honest_es256_signature_verifies():
    s = forge.Signer.generate()
    h, c = forge.base_grant("https://plat.example", "https://as.example", subject="wimse://plat/agent/1")
    tok = forge.compact(h, c, s)
    hb, pb, sb = tok.split(".")
    signing_input = f"{hb}.{pb}".encode()
    raw = _b64u_dec(sb)
    r = int.from_bytes(raw[:32], "big")
    sig_s = int.from_bytes(raw[32:], "big")
    der = asym_utils.encode_dss_signature(r, sig_s)
    # Must verify against the signer's public key; raises if invalid.
    s.key.public_key().verify(der, signing_input, ec.ECDSA(hashes.SHA256()))


def test_alg_none_has_empty_signature():
    s = forge.Signer.generate()
    h, c = forge.base_grant("https://plat.example", "https://as.example", subject="a")
    tok = forge.compact(h, c, s, alg="none")
    assert tok.endswith("."), tok  # empty final segment


def test_corpus_covers_the_checklist():
    s, cases = forge.build_corpus("https://plat.example", "https://as.example",
                                  subject="wimse://plat/agent/1")
    checks = {c.check_id for c in cases}
    for required in ("CTRL", "C1", "C2", "C4", "C5", "C7", "C9", "C11"):
        assert required in checks, (required, checks)
    # Every assertion is a 3-part compact JWS.
    for c in cases:
        assert c.assertion.count(".") == 2, c.name
    # The replay pair shares one assertion.
    r1 = next(c for c in cases if c.name == "C5-replay-1")
    r2 = next(c for c in cases if c.name == "C5-replay-2")
    assert r1.assertion == r2.assertion
    # Scope-ceiling cases carry the request parameter in meta, not the assertion,
    # and record the asserted ceiling (None when the grant omits scope).
    c11 = [c for c in cases if c.check_id == "C11"]
    assert len(c11) == 5
    assert all(c.meta.get("requested_scope") for c in c11)
    assert next(c for c in c11 if c.name == "C11-no-scope-claim").meta["asserted_scope"] is None


def _verifies(signer, token):
    hb, pb, sb = token.split(".")
    raw = _b64u_dec(sb)
    if len(raw) != 64:
        return False
    der = asym_utils.encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                          int.from_bytes(raw[32:], "big"))
    try:
        signer.key.public_key().verify(der, f"{hb}.{pb}".encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def test_key_injection_cases_are_signed_by_attacker():
    """Regression: C2 injection grants must NOT verify under the trusted key,
    otherwise an AS that correctly ignores the header looks vulnerable."""
    s, cases = forge.build_corpus("https://plat.example", "https://as.example", subject="a")
    for name in ("C2-embedded-jwk", "C2-jku", "C2-x5u"):
        case = next(c for c in cases if c.name == name)
        assert not _verifies(s, case.assertion), name
    control = next(c for c in cases if c.name == "control-valid")
    assert _verifies(s, control.assertion)


def test_spec_typ_only_and_key_roundtrip(tmp_path):
    s = forge.Signer.generate()
    jwk_path = s.save(tmp_path / "k.pem")
    assert (tmp_path / "k.pem").stat().st_mode & 0o777 == 0o600
    s2 = forge.Signer.load(tmp_path / "k.pem")
    assert s2.public_jwk() == s.public_jwk()
    assert jwk_path.exists()
    _, cases = forge.build_corpus("https://p", "https://a", subject="x", signer=s2)
    control = next(c for c in cases if c.name == "control-valid")
    import json as _j
    hdr = _j.loads(_b64u_dec(control.assertion.split(".")[0]))
    assert hdr["typ"] == "oauth-wag+jwt"
    # every valid-grant case uses the spec typ
    for c in cases:
        if c.expect in ("accept", "scope-ceiling", "accept-then-reject"):
            assert _j.loads(_b64u_dec(c.assertion.split(".")[0]))["typ"] == "oauth-wag+jwt", c.name
    # the non-spec draft -01 typ is a confusion case that must be rejected
    wag = next(c for c in cases if c.name == "C1-typ-wag+jwt")
    assert wag.expect == "reject"


if __name__ == "__main__":
    test_honest_es256_signature_verifies()
    test_alg_none_has_empty_signature()
    test_corpus_covers_the_checklist()
    print("ok")
