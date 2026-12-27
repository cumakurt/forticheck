"""RFC 6238 TOTP for optional administrator multi-factor authentication."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _normalize(secret: str) -> str:
    return secret.replace(" ", "").replace("-", "").upper()


def code_for(secret: str, timestamp: float | None = None) -> str:
    key = base64.b32decode(_normalize(secret) + "=" * (-len(_normalize(secret)) % 8))
    counter = int((timestamp if timestamp is not None else time.time()) // STEP)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def verify(secret: str, code: str) -> bool:
    candidate = "".join(character for character in code.strip() if character.isdigit())
    if len(candidate) != DIGITS or not _normalize(secret):
        return False
    now = time.time()
    return any(
        hmac.compare_digest(code_for(secret, now + offset * STEP), candidate)
        for offset in (-1, 0, 1)
    )


def provisioning_uri(name: str, secret: str, issuer: str = "FortiCheck") -> str:
    label = quote(f"{issuer}:{name}", safe="")
    return (
        f"otpauth://totp/{label}?secret={_normalize(secret)}"
        f"&issuer={quote(issuer, safe='')}&digits={DIGITS}&period={STEP}"
    )
