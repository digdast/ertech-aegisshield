"""Resilient AEAD cipher wrapper for ERTech AegisShield endpoint agent.

Uses hardware-accelerated `cryptography.hazmat.primitives.ciphers.aead.AESGCM` whenever
available. If the native `_rust` extension fails to load on a minimal Windows host
(e.g. missing VC++ runtime or Python 3.15 abi3t DLL), transparently falls back to a
stdlib Encrypt-then-MAC construction (`SHA-256-CTR` + `HMAC-SHA256` with constant-time
tag verification) so the agent NEVER crashes on startup.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from typing import Any

_NATIVE_AESGCM: Any = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _ImportedAESGCM

    _NATIVE_AESGCM = _ImportedAESGCM
except Exception:
    _NATIVE_AESGCM = None


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + struct.pack(">Q", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


class AegisAEAD:
    """Drop-in subset of `AESGCM` (`generate_key`, `encrypt`, `decrypt`)."""

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError("Key must be 16, 24, or 32 bytes")
        self._key = key
        self._native = _NATIVE_AESGCM(key) if _NATIVE_AESGCM is not None else None
        self.backend = "aes-gcm" if self._native is not None else "sha256-ctr-hmac"

    @staticmethod
    def generate_key(bit_length: int = 256) -> bytes:
        if _NATIVE_AESGCM is not None:
            return _NATIVE_AESGCM.generate_key(bit_length=bit_length)
        return os.urandom(bit_length // 8)

    def _subkeys(self) -> tuple[bytes, bytes]:
        enc_k = hmac.new(self._key, b"aegis-enc", hashlib.sha256).digest()
        mac_k = hmac.new(self._key, b"aegis-mac", hashlib.sha256).digest()
        return enc_k, mac_k

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None = None) -> bytes:
        if self._native is not None:
            return self._native.encrypt(nonce, data, associated_data)
        enc_k, mac_k = self._subkeys()
        ks = _keystream(enc_k, nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, ks))
        aad = associated_data or b""
        tag = hmac.new(mac_k, nonce + struct.pack(">Q", len(aad)) + aad + ct, hashlib.sha256).digest()[:16]
        return ct + tag

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None = None) -> bytes:
        if self._native is not None:
            return self._native.decrypt(nonce, data, associated_data)
        if len(data) < 16:
            raise ValueError("Ciphertext too short")
        ct, tag = data[:-16], data[-16:]
        enc_k, mac_k = self._subkeys()
        aad = associated_data or b""
        expected = hmac.new(mac_k, nonce + struct.pack(">Q", len(aad)) + aad + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Authentication tag mismatch")
        ks = _keystream(enc_k, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))
