"""Per-lab capture flags, derived from a local secret so they cannot be guessed
or read out of the repo."""

from __future__ import annotations

import hashlib
import hmac


def flag_for(secret: bytes, lab: str) -> str:
    digest = hmac.new(secret, lab.encode(), hashlib.sha256).hexdigest()[:12]
    return f"WAGYU{{{lab}-{digest}}}"


def check(secret: bytes, lab: str, submitted: str) -> bool:
    return hmac.compare_digest(flag_for(secret, lab).encode(), submitted.encode())
