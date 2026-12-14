"""The lab's agent platform (platform.example): it issues a low-privilege WAG
for the reporter agent and an OIDC-style ID token for the admin bot. Also the
leaked keys some labs hand out on purpose."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization

from wagyu.forge import Signer, base_grant, compact

from .as_core import ADMIN_BOT, REPORTER
from .labs import EVIL_PLATFORM, PLATFORM, READ, STAGING_PLATFORM
from .state import LabState

LIFETIME = 300


def grant(state: LabState, audience: str) -> str:
    h, c = base_grant(PLATFORM, audience, subject=REPORTER, scope=READ,
                      lifetime=LIFETIME, kid=state.platform.kid)
    return compact(h, c, state.platform)


def id_token(state: LabState, audience: str) -> str:
    h, c = base_grant(PLATFORM, audience, subject=ADMIN_BOT, scope=None,
                      lifetime=LIFETIME, kid=state.platform.kid)
    h["typ"] = "JWT"
    return compact(h, c, state.platform)


def private_pem(signer: Signer) -> str:
    return signer.key.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()


def attacker_key(state: LabState) -> dict:
    return {"issuer": EVIL_PLATFORM, "kid": state.evil_platform.kid,
            "private_key_pem": private_pem(state.evil_platform)}


def staging_quickstart(state: LabState) -> str:
    return (
        "# Staging quickstart\n\n"
        "Use the staging platform to try WAG grants against this server.\n\n"
        f"- Issuer: `{STAGING_PLATFORM}`\n"
        f"- Key id (kid): `{state.staging.kid}`\n"
        "- Algorithm: ES256, typ `oauth-wag+jwt`\n\n"
        "## Sample signing key (do not use in production)\n\n"
        f"```\n{private_pem(state.staging)}```\n"
    )
