"""Authoritative OpenSSL & IANA TLS cipher-suite mapping table and date/protocol helpers.

Convention notes (Group A5):
- RC4 is always modelled as a ``stream-cipher`` (never ``block-cipher``).
- AES-CCM8 uses AES-128 or AES-256 key size with a 64-bit authentication tag;
  ``key_size`` (128 or 256) and ``tag_length`` (64) are tracked separately.
- DES has a 56-bit effective key size (64-bit block).
- 3DES (EDE-CBC) is recorded with 112-bit effective security strength per NIST SP 800-57
  (168-bit nominal keying material; documented here as ``key_size=112``).
- IDEA has a 128-bit key size (64-bit block).
- ChaCha20-Poly1305 has a 256-bit key size and 128-bit tag length.
- Unknown cipher suites return ``None`` so callers emit a diagnostic instead of guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class CipherSuiteSpec:
    iana_name: str
    openssl_name: str
    identifiers: tuple[str, str]
    key_exchange: str  # e.g. "ECDHE", "DHE", "RSA", "TLS13-KEX", "ADH", "AECDH"
    authentication: str  # e.g. "RSA", "ECDSA", "TLS13-AUTH", "ANON"
    cipher: str  # e.g. "AES-256-GCM", "RC4", "DES", "3DES", "ChaCha20-Poly1305"
    primitive: str  # CycloneDX 1.7 enum: "ae", "block-cipher", "stream-cipher", "other"
    mode: str | None  # CycloneDX 1.7 enum: "gcm", "ccm", "cbc", None
    key_size: int | None  # bits (symmetric key size)
    tag_length: int | None  # bits (for AEAD modes like GCM/CCM/CCM8/Poly1305)
    hash_alg: str | None  # e.g. "SHA-384", "SHA-256", "SHA-1", "MD5"
    weak: bool = False
    weak_reason: str = ""


# Canonical IANA / OpenSSL cipher-suite registry.
# Every entry has verified IANA name, 2-byte hex identifier, and exact primitive parameters.
_SUITE_SPECS: tuple[CipherSuiteSpec, ...] = (
    # --- TLS 1.3 ---
    CipherSuiteSpec("TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", ("0x13", "0x02"), "TLS13-KEX", "TLS13-AUTH", "AES-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", ("0x13", "0x01"), "TLS13-KEX", "TLS13-AUTH", "AES-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", ("0x13", "0x03"), "TLS13-KEX", "TLS13-AUTH", "ChaCha20-Poly1305", "ae", None, 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256", ("0x13", "0x04"), "TLS13-KEX", "TLS13-AUTH", "AES-128-CCM", "ae", "ccm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_AES_128_CCM_8_SHA256", "TLS_AES_128_CCM_8_SHA256", ("0x13", "0x05"), "TLS13-KEX", "TLS13-AUTH", "AES-128-CCM", "ae", "ccm", 128, 64, "SHA-256"),

    # --- ECDHE-RSA ---
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", ("0xC0", "0x30"), "ECDHE", "RSA", "AES-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", ("0xC0", "0x2F"), "ECDHE", "RSA", "AES-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", ("0xCC", "0xA8"), "ECDHE", "RSA", "ChaCha20-Poly1305", "ae", None, 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384", ("0xC0", "0x28"), "ECDHE", "RSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-384"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256", ("0xC0", "0x27"), "ECDHE", "RSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA", ("0xC0", "0x14"), "ECDHE", "RSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-1"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA", ("0xC0", "0x13"), "ECDHE", "RSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-RSA-DES-CBC3-SHA", ("0xC0", "0x12"), "ECDHE", "RSA", "3DES-CBC", "block-cipher", "cbc", 112, None, "SHA-1", True, "3DES (Sweet32)"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE-RSA-RC4-SHA", ("0xC0", "0x11"), "ECDHE", "RSA", "RC4", "stream-cipher", None, 128, None, "SHA-1", True, "RC4 stream cipher"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-RSA-CAMELLIA256-SHA384", ("0xC0", "0x77"), "ECDHE", "RSA", "Camellia-256-CBC", "block-cipher", "cbc", 256, None, "SHA-384"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-RSA-CAMELLIA128-SHA256", ("0xC0", "0x76"), "ECDHE", "RSA", "Camellia-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-RSA-ARIA256-GCM-SHA384", ("0xC0", "0x61"), "ECDHE", "RSA", "ARIA-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-RSA-ARIA128-GCM-SHA256", ("0xC0", "0x60"), "ECDHE", "RSA", "ARIA-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),

    # --- ECDHE-ECDSA ---
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", ("0xC0", "0x2C"), "ECDHE", "ECDSA", "AES-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", ("0xC0", "0x2B"), "ECDHE", "ECDSA", "AES-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", ("0xCC", "0xA9"), "ECDHE", "ECDSA", "ChaCha20-Poly1305", "ae", None, 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE-ECDSA-AES256-CCM", ("0xC0", "0xAD"), "ECDHE", "ECDSA", "AES-256-CCM", "ae", "ccm", 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE-ECDSA-AES128-CCM", ("0xC0", "0xAC"), "ECDHE", "ECDSA", "AES-128-CCM", "ae", "ccm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ECDHE-ECDSA-AES256-CCM8", ("0xC0", "0xAF"), "ECDHE", "ECDSA", "AES-256-CCM", "ae", "ccm", 256, 64, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ECDHE-ECDSA-AES128-CCM8", ("0xC0", "0xAE"), "ECDHE", "ECDSA", "AES-128-CCM", "ae", "ccm", 128, 64, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384", ("0xC0", "0x24"), "ECDHE", "ECDSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-384"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256", ("0xC0", "0x23"), "ECDHE", "ECDSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA", ("0xC0", "0x0A"), "ECDHE", "ECDSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-1"),
    CipherSuiteSpec("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA", ("0xC0", "0x09"), "ECDHE", "ECDSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),

    # --- DHE-RSA ---
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384", ("0x00", "0x9F"), "DHE", "RSA", "AES-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256", ("0x00", "0x9E"), "DHE", "RSA", "AES-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE-RSA-CHACHA20-POLY1305", ("0xCC", "0xAA"), "DHE", "RSA", "ChaCha20-Poly1305", "ae", None, 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_256_CCM", "DHE-RSA-AES256-CCM", ("0xC0", "0x9F"), "DHE", "RSA", "AES-256-CCM", "ae", "ccm", 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_128_CCM", "DHE-RSA-AES128-CCM", ("0xC0", "0x9E"), "DHE", "RSA", "AES-128-CCM", "ae", "ccm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_256_CCM_8", "DHE-RSA-AES256-CCM8", ("0xC0", "0xA3"), "DHE", "RSA", "AES-256-CCM", "ae", "ccm", 256, 64, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_128_CCM_8", "DHE-RSA-AES128-CCM8", ("0xC0", "0xA2"), "DHE", "RSA", "AES-128-CCM", "ae", "ccm", 128, 64, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256", ("0x00", "0x6B"), "DHE", "RSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256", ("0x00", "0x67"), "DHE", "RSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA", ("0x00", "0x39"), "DHE", "RSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-1"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA", ("0x00", "0x33"), "DHE", "RSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "EDH-RSA-DES-CBC3-SHA", ("0x00", "0x16"), "DHE", "RSA", "3DES-CBC", "block-cipher", "cbc", 112, None, "SHA-1", True, "3DES (Sweet32)"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_DES_CBC_SHA", "EDH-RSA-DES-CBC-SHA", ("0x00", "0x15"), "DHE", "RSA", "DES-CBC", "block-cipher", "cbc", 56, None, "SHA-1", True, "DES 56-bit"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", "DHE-RSA-CAMELLIA256-SHA256", ("0x00", "0xC4"), "DHE", "RSA", "Camellia-256-CBC", "block-cipher", "cbc", 256, None, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "DHE-RSA-CAMELLIA128-SHA256", ("0x00", "0xBE"), "DHE", "RSA", "Camellia-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "DHE-RSA-CAMELLIA256-SHA", ("0x00", "0x88"), "DHE", "RSA", "Camellia-256-CBC", "block-cipher", "cbc", 256, None, "SHA-1"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "DHE-RSA-CAMELLIA128-SHA", ("0x00", "0x45"), "DHE", "RSA", "Camellia-128-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_SEED_CBC_SHA", "DHE-RSA-SEED-SHA", ("0x00", "0x9A"), "DHE", "RSA", "SEED-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "DHE-RSA-ARIA256-GCM-SHA384", ("0xC0", "0x53"), "DHE", "RSA", "ARIA-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "DHE-RSA-ARIA128-GCM-SHA256", ("0xC0", "0x52"), "DHE", "RSA", "ARIA-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),

    # --- Static RSA ---
    CipherSuiteSpec("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384", ("0x00", "0x9D"), "RSA", "RSA", "AES-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256", ("0x00", "0x9C"), "RSA", "RSA", "AES-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_256_CCM", "AES256-CCM", ("0xC0", "0x9D"), "RSA", "RSA", "AES-256-CCM", "ae", "ccm", 256, 128, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_128_CCM", "AES128-CCM", ("0xC0", "0x9C"), "RSA", "RSA", "AES-128-CCM", "ae", "ccm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_256_CCM_8", "AES256-CCM8", ("0xC0", "0xA1"), "RSA", "RSA", "AES-256-CCM", "ae", "ccm", 256, 64, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_128_CCM_8", "AES128-CCM8", ("0xC0", "0xA0"), "RSA", "RSA", "AES-128-CCM", "ae", "ccm", 128, 64, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256", ("0x00", "0x3D"), "RSA", "RSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256", ("0x00", "0x3C"), "RSA", "RSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA", ("0x00", "0x35"), "RSA", "RSA", "AES-256-CBC", "block-cipher", "cbc", 256, None, "SHA-1"),
    CipherSuiteSpec("TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", ("0x00", "0x2F"), "RSA", "RSA", "AES-128-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA", ("0x00", "0x0A"), "RSA", "RSA", "3DES-CBC", "block-cipher", "cbc", 112, None, "SHA-1", True, "3DES (Sweet32)"),
    CipherSuiteSpec("TLS_RSA_WITH_DES_CBC_SHA", "DES-CBC-SHA", ("0x00", "0x09"), "RSA", "RSA", "DES-CBC", "block-cipher", "cbc", 56, None, "SHA-1", True, "DES 56-bit"),
    CipherSuiteSpec("TLS_RSA_WITH_RC4_128_SHA", "RC4-SHA", ("0x00", "0x05"), "RSA", "RSA", "RC4", "stream-cipher", None, 128, None, "SHA-1", True, "RC4 stream cipher"),
    CipherSuiteSpec("TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5", ("0x00", "0x04"), "RSA", "RSA", "RC4", "stream-cipher", None, 128, None, "MD5", True, "RC4 + MD5"),
    CipherSuiteSpec("TLS_RSA_WITH_IDEA_CBC_SHA", "IDEA-CBC-SHA", ("0x00", "0x07"), "RSA", "RSA", "IDEA-CBC", "block-cipher", "cbc", 128, None, "SHA-1", True, "Legacy IDEA cipher"),
    CipherSuiteSpec("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", "CAMELLIA256-SHA256", ("0x00", "0xC0"), "RSA", "RSA", "Camellia-256-CBC", "block-cipher", "cbc", 256, None, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "CAMELLIA128-SHA256", ("0x00", "0xBA"), "RSA", "RSA", "Camellia-128-CBC", "block-cipher", "cbc", 128, None, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "CAMELLIA256-SHA", ("0x00", "0x84"), "RSA", "RSA", "Camellia-256-CBC", "block-cipher", "cbc", 256, None, "SHA-1"),
    CipherSuiteSpec("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "CAMELLIA128-SHA", ("0x00", "0x41"), "RSA", "RSA", "Camellia-128-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_RSA_WITH_SEED_CBC_SHA", "SEED-SHA", ("0x00", "0x96"), "RSA", "RSA", "SEED-CBC", "block-cipher", "cbc", 128, None, "SHA-1"),
    CipherSuiteSpec("TLS_RSA_WITH_ARIA_256_GCM_SHA384", "ARIA256-GCM-SHA384", ("0xC0", "0x51"), "RSA", "RSA", "ARIA-256-GCM", "ae", "gcm", 256, 128, "SHA-384"),
    CipherSuiteSpec("TLS_RSA_WITH_ARIA_128_GCM_SHA256", "ARIA128-GCM-SHA256", ("0xC0", "0x50"), "RSA", "RSA", "ARIA-128-GCM", "ae", "gcm", 128, 128, "SHA-256"),
    CipherSuiteSpec("TLS_RSA_WITH_NULL_SHA256", "NULL-SHA256", ("0x00", "0x3B"), "RSA", "RSA", "NULL", "other", None, 0, None, "SHA-256", True, "NULL encryption"),
    CipherSuiteSpec("TLS_RSA_WITH_NULL_SHA", "NULL-SHA", ("0x00", "0x02"), "RSA", "RSA", "NULL", "other", None, 0, None, "SHA-1", True, "NULL encryption"),
    CipherSuiteSpec("TLS_RSA_WITH_NULL_MD5", "NULL-MD5", ("0x00", "0x01"), "RSA", "RSA", "NULL", "other", None, 0, None, "MD5", True, "NULL encryption + MD5"),
    CipherSuiteSpec("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC4-MD5", ("0x00", "0x03"), "RSA", "RSA", "RC4", "stream-cipher", None, 40, None, "MD5", True, "EXPORT RC4-40"),
    CipherSuiteSpec("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-DES-CBC-SHA", ("0x00", "0x08"), "RSA", "RSA", "DES-CBC", "block-cipher", "cbc", 40, None, "SHA-1", True, "EXPORT DES-40"),
)

# Build case-insensitive lookup index covering both IANA and OpenSSL names + common aliases
_CIPHER_INDEX: dict[str, CipherSuiteSpec] = {}
for _spec in _SUITE_SPECS:
    _CIPHER_INDEX[_spec.iana_name.upper()] = _spec
    _CIPHER_INDEX[_spec.openssl_name.upper()] = _spec

# Common OpenSSL alias names for DHE (EDH vs DHE)
_ALIASES: dict[str, str] = {
    "DHE-RSA-DES-CBC3-SHA": "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    "DHE-RSA-DES-CBC-SHA": "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    "EDH-RSA-AES256-GCM-SHA384": "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "EDH-RSA-AES128-GCM-SHA256": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    "EDH-RSA-AES256-SHA256": "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    "EDH-RSA-AES128-SHA256": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    "EDH-RSA-AES256-SHA": "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    "EDH-RSA-AES128-SHA": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
}
for _alias, _target in _ALIASES.items():
    _CIPHER_INDEX[_alias.upper()] = _CIPHER_INDEX[_target.upper()]


def lookup_cipher_suite(name: str) -> CipherSuiteSpec | None:
    """Look up an OpenSSL or IANA cipher suite name.

    Returns ``None`` for unknown suites (callers must emit a diagnostic, never guess).
    """
    if not name:
        return None
    # Strip any trailing protocol suffix if legacy input still has "(TLSv1.2)"
    cleaned = re.sub(r"\s*\((?:TLS|SSL)[^)]*\)\s*$", "", str(name).strip(), flags=re.IGNORECASE)
    return _CIPHER_INDEX.get(cleaned.upper())


def normalize_protocol_version(raw: str | None) -> tuple[str, str]:
    """Return ``(proto_type, version)`` such as ``('tls', '1.2')`` or ``('tls', '3.0')`` for SSLv3."""
    s = str(raw or "").strip().upper()
    if "1.3" in s:
        return "tls", "1.3"
    if "1.2" in s:
        return "tls", "1.2"
    if "1.1" in s:
        return "tls", "1.1"
    if "1.0" in s or s == "TLSV1" or s == "TLS 1":
        return "tls", "1.0"
    if "SSL" in s and "3" in s:
        return "tls", "SSLv3"
    if "SSL" in s and "2" in s:
        return "tls", "SSLv2"
    return "tls", s or "unknown"


def is_deprecated_protocol(version: str) -> bool:
    v = str(version or "").strip().upper()
    return v in ("SSLV2", "SSLV3", "SSL 2", "SSL 3", "SSL 3.0", "1.0", "1.1", "TLSV1.0", "TLSV1.1", "TLS 1.0", "TLS 1.1")


def parse_cert_date_iso(raw: str | None) -> str | None:
    """Convert raw OpenSSL date strings (e.g. 'Dec 31 16:00:24 1969 GMT') to ISO 8601 UTC.

    Preserves the exact source timestamp without altering/fixing implausible dates.
    Returns ``None`` if input is empty or unparseable.
    """
    if not raw:
        return None
    text = str(raw).strip()
    if not text or text.upper() in ("N/A", "NONE", "UNKNOWN"):
        return None

    # Already ISO 8601
    try:
        iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    # OpenSSL ASN.1 text format: "Dec 31 16:00:24 1969 GMT" (with single or double space on day)
    normalized = re.sub(r"\s+", " ", text)
    for fmt in (
        "%b %d %H:%M:%S %Y GMT",
        "%b %d %H:%M:%S %Y UTC",
        "%b %d %H:%M:%S %Y",
        "%Y-%m-%d %H:%M:%S GMT",
        "%Y-%m-%d %H:%M:%S UTC",
    ):
        try:
            dt = datetime.strptime(normalized, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return None


def normalize_sig_algorithm(raw: str | None) -> tuple[str, str, bool]:
    """Return ``(canonical_name, hash_name, is_weak)`` for a certificate signature algorithm."""
    s = re.sub(r"^Signature Algorithm:\s*", "", str(raw or "").strip(), flags=re.IGNORECASE)
    low = s.lower()
    if not s:
        return "unknown", "unknown", False
    if "md5" in low:
        return "MD5-RSA" if "rsa" in low else s, "MD5", True
    if "sha1" in low or "sha-1" in low:
        return "SHA1-RSA" if "rsa" in low else s, "SHA-1", True
    if "sha256" in low:
        if "ecdsa" in low:
            return "ECDSA-SHA256", "SHA-256", False
        if "rsa" in low:
            return "SHA256-RSA", "SHA-256", False
    if "sha384" in low:
        if "ecdsa" in low:
            return "ECDSA-SHA384", "SHA-384", False
        if "rsa" in low:
            return "SHA384-RSA", "SHA-384", False
    if "sha512" in low:
        if "ecdsa" in low:
            return "ECDSA-SHA512", "SHA-512", False
        if "rsa" in low:
            return "SHA512-RSA", "SHA-512", False
    if "ed25519" in low:
        return "Ed25519", "SHA-512", False
    if "ed448" in low:
        return "Ed448", "SHAKE256", False
    return s, "unknown", False


def all_mapped_suites() -> tuple[CipherSuiteSpec, ...]:
    """Return all registered cipher-suite specifications for testing and documentation."""
    return _SUITE_SPECS


def hash_output_bits(hash_name: str | None) -> int | None:
    if not hash_name:
        return None
    return {
        "MD5": 128,
        "SHA-1": 160,
        "SHA-256": 256,
        "SHA-384": 384,
        "SHA-512": 512,
    }.get(hash_name.upper())
