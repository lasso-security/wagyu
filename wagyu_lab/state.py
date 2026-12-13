"""Lab state: signing keys and the flag secret, created on first use."""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path

from wagyu.forge import Signer

SECRET_LEN = 32


class StateError(Exception):
    """The lab state directory is missing or holds an invalid file."""


def _signer(state_dir: Path, filename: str, kid: str) -> Signer:
    path = state_dir / filename
    if path.exists():
        try:
            return Signer.load(path, kid)
        except (ValueError, TypeError) as e:
            raise StateError(f"{path} is not a valid EC P-256 private key ({e}). "
                             f"Delete it to generate a new key.") from e
    s = Signer.generate(kid)
    s.save(path)
    return s


def read_secret(state_dir: Path) -> bytes:
    """Load and validate the flag secret. Never creates one."""
    sp = Path(state_dir) / "secret"
    if not sp.is_file():
        raise StateError(f"no lab state at {state_dir}: start the lab once "
                         f"(python3 -m wagyu_lab) or pass --state-dir")
    data = sp.read_bytes()
    if len(data) != SECRET_LEN:
        raise StateError(f"{sp} is invalid ({len(data)} bytes, expected "
                         f"{SECRET_LEN}). Delete it to generate a new secret; "
                         f"every flag will change.")
    return data


def _write_secret(sp: Path) -> bytes:
    """Write a new secret via a 0600 temp file and an atomic rename, so a crash
    never leaves a short secret behind."""
    data = secrets.token_bytes(SECRET_LEN)
    fd, tmp = tempfile.mkstemp(dir=str(sp.parent), prefix=".secret-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, sp)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return data


class LabState:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        sp = self.dir / "secret"
        # Regenerate only when absent; a present but invalid secret is refused.
        self.secret = read_secret(self.dir) if sp.exists() else _write_secret(sp)
        self.platform = _signer(self.dir, "platform.pem", "platform-1")
        self.evil_platform = _signer(self.dir, "evil-platform.pem", "evil-1")
        self.staging = _signer(self.dir, "staging.pem", "staging-1")
        self.as_signer = _signer(self.dir, "as.pem", "lab-as-1")
