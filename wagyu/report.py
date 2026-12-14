"""Render a passive scan result as human-readable text or JSON."""

from __future__ import annotations

import json
import re
from dataclasses import asdict

from .passive import ScanResult

_GLYPH = {
    "fail": "[FAIL]",
    "warn": "[WARN]",
    "needs-active": "[ACTV]",
    "pass": "[ pass]",
    "info": "[ info]",
    "error": "[ ERR ]",
}


def to_json(res: ScanResult) -> str:
    out = {
        "target": res.target,
        "role": res.role,
        "prm_url": res.prm_url,
        "discovery_url": res.discovery_url,
        "jwks_url": res.jwks_url,
        "errors": res.errors,
        "findings": [asdict(f) for f in res.ranked()],
    }
    return json.dumps(out, indent=2, sort_keys=False)


# C0 and C1 control characters (ESC included). Remote metadata can carry them,
# and printed raw they could rewrite what the terminal shows.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _safe(text) -> str:
    """Printable form of remote-supplied text: controls become \\xNN escapes."""
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", str(text))


def to_text(res: ScanResult) -> str:
    lines: list[str] = []
    lines.append(f"WAG passive posture scan: {_safe(res.target)}  [role: {res.role}]")
    if res.prm_url:
        lines.append(f"  resource:  {_safe(res.prm_url)}")
    lines.append(f"  discovery: {_safe(res.discovery_url or '(none)')}")
    lines.append(f"  jwks:      {_safe(res.jwks_url or '(none)')}")
    lines.append("")

    ranked = res.ranked()
    actionable = [f for f in ranked if f.status in ("fail", "warn")]
    active = [f for f in ranked if f.status == "needs-active"]
    errors = [f for f in ranked if f.status == "error"]
    rest = [f for f in ranked if f.status in ("pass", "info")]

    def block(title: str, items: list) -> None:
        if not items:
            return
        lines.append(title)
        for f in items:
            lines.append(f"  {_GLYPH.get(f.status, '[?]')} {f.check_id} {_safe(f.title)}  ({f.severity})")
            for ln in _wrap(_safe(f.detail), 74):
                lines.append(f"         {ln}")
        lines.append("")

    block("POSTURE SIGNALS (passive, worth an authorized closer look):", actionable)
    block("ACTIVE-ONLY (needs authorized testing to confirm):", active)
    block("SCANNER ERRORS (wagyu could not complete these checks):", errors)
    block("OK / INFO:", rest)

    nfail = sum(1 for f in ranked if f.status == "fail")
    nwarn = sum(1 for f in ranked if f.status == "warn")
    nactive = len(active)
    nerr = len(errors)
    err_part = f", {nerr} scanner error{'s' if nerr != 1 else ''}" if nerr else ""
    lines.append(f"summary: {nfail} fail, {nwarn} warn, {nactive} active-only{err_part}. "
                 f"Passive signals are leads, not confirmed vulnerabilities.")
    return "\n".join(lines)


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    out, cur = [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            out.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        out.append(cur)
    return out
