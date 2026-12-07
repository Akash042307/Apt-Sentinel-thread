"""Authenticated Field Encryption (HKDF + HMAC-SHA256 CTR) & RFC 6238 TOTP MFA."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

from .config import get_settings


def _derive_keys(context: bytes = b"apt-sentinel-field-enc-v1") -> tuple[bytes, bytes]:
    settings = get_settings()
    master = (getattr(settings, "app_encryption_key", "") or settings.effective_jwt_secret).encode("utf-8")
    enc_key = hmac.new(master, context + b":enc", hashlib.sha256).digest()
    mac_key = hmac.new(master, context + b":mac", hashlib.sha256).digest()
    return enc_key, mac_key


def encrypt_secret(plaintext: str) -> str:
    """Encrypt sensitive field (e.g. TOTP seed or API credential) using EtM authenticated stream cipher."""
    if not plaintext:
        return ""
    enc_key, mac_key = _derive_keys()
    iv = secrets.token_bytes(16)
    raw = plaintext.encode("utf-8")
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(raw):
        keystream.extend(hmac.new(enc_key, iv + struct.pack(">I", counter), hashlib.sha256).digest())
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(raw, keystream[: len(raw)]))
    tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    return "enc_v1:" + base64.urlsafe_b64encode(iv + tag + ciphertext).decode("ascii")


def decrypt_secret(token: Optional[str]) -> str:
    """Verify HMAC tag and decrypt `enc_v1:` ciphertext safely."""
    if not token:
        return ""
    if not token.startswith("enc_v1:"):
        return token
    enc_key, mac_key = _derive_keys()
    blob = base64.urlsafe_b64decode(token[7:].encode("ascii"))
    if len(blob) < 48:
        raise ValueError("Corrupted encrypted secret payload.")
    iv, tag, ciphertext = blob[:16], blob[16:48], blob[48:]
    expected_tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("HMAC verification failed while decrypting secret.")
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        keystream.extend(hmac.new(enc_key, iv + struct.pack(">I", counter), hashlib.sha256).digest())
        counter += 1
    raw = bytes(a ^ b for a, b in zip(ciphertext, keystream[: len(ciphertext)]))
    return raw.decode("utf-8")


def generate_totp_secret() -> str:
    """Generate a RFC 4648 Base32 160-bit TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp_code(secret_b32: str, *, for_time: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    padded = secret_b32.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def verify_totp_code(secret_b32: str, code: str, *, window: int = 1) -> bool:
    clean = (code or "").strip().replace(" ", "")
    if not clean.isdigit() or len(clean) != 6:
        return False
    now = int(time.time())
    for delta in range(-window, window + 1):
        expected = compute_totp_code(secret_b32, for_time=now + delta * 30)
        if hmac.compare_digest(clean, expected):
            return True
    return False


def build_otpauth_uri(email: str, secret_b32: str, issuer: str = "APT Sentinel SOC") -> str:
    return (
        f"otpauth://totp/{quote(issuer)}:{quote(email)}"
        f"?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )
