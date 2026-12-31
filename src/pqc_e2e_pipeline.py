"""M1 reproducible pipeline: ETSI GS QKD 014 + ML-KEM-768/classic envelope benchmark.

This module implements the M1 experiment building blocks for
``open_qkd_pqc_e2e``:

* a hybrid transport -> storage key-wrapping pipeline built on the M0
  simulator (:mod:`src.qkd014_sim`) and explicit baselines;
* four envelope-encryption modes:
    - ``classic_rsa_aes``  : RSA-2048 OAEP-SHA256 wraps a DEK, AES-256-GCM payload
    - ``pqc_only``         : ML-KEM-768 + HKDF-SHA256 wraps a DEK, AES-256-GCM payload
    - ``qkd014_only``      : ETSI GS QKD 014 key + HKDF-SHA256 wraps a DEK, AES-256-GCM
    - ``hybrid_qkd_pqc``   : QKD-014 key XOR ML-KEM-768 secret -> HKDF-SHA256 wraps a DEK,
                             AES-256-GCM payload
* fault/degradation behaviour: QKD key exhaustion, link-down buffer drain and
  KME outage with either ``fail_closed`` or ``graceful_failover`` (PQC-only)
  policy;
* tamper verification: corrupted ciphertext, wrapped key, KEM ciphertext,
  header fields, wrong ``key_ID`` and mismatched KDF context all fail closed;
* deterministic byte-level invariant checks used by the M1 benchmark.

Envelope format (version 1, big-endian length prefixes)::

    magic           4 bytes  b"QPE1"
    version         1 byte   1
    header_len      u32      canonical JSON header bytes
    header          header_len bytes
    kem_ct_len      u32      ML-KEM-768 ciphertext (0 for classic / qkd-only)
    kem_ct          kem_ct_len bytes
    wrap_nonce_len  1 byte   12 for AEAD key wrapping, 0 for RSA-OAEP
    wrap_nonce      wrap_nonce_len bytes
    wrapped_key_len u32      wrapped DEK
    wrapped_key     wrapped_key_len bytes
    payload_nonce   12 bytes AES-256-GCM nonce
    ciphertext_len  u32      plaintext || 16-byte GCM tag
    ciphertext      ciphertext_len bytes

The canonical header bytes are used as AEAD associated data and as the
RSA-OAEP label.  For all HKDF modes the KDF ``info`` is a canonical JSON
object binding protocol version, effective mode, ``key_ID``, security grade
and caller context.  For the hybrid mode the key-derivation input is
``QKD_key XOR ML-KEM_shared_secret`` with ``SHA-256(kem_ciphertext)`` as the
HKDF salt; both shares are required to recover the KEK.

Honest scope
------------
This is a software, single-host, CPU-only M1 testbed.  The QKD KME is the M0
ETSI GS QKD 014 simulator over localhost HTTP/JSON, not physical QKD
hardware.  ML-KEM-768 is a software backend (``cryptography`` native when
available, otherwise ``kyber-py`` pure Python).  QRNG is modelled by
``secrets`` / OS CSPRNG.  No HSM, production KMS, or WAN measurement is
claimed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import urllib.error
from dataclasses import dataclass, replace
from typing import Any, Mapping, Optional, Sequence, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.qkd014_sim import (
    KME014Client,
    KME014ClientError,
    KMEConfig,
    SimulatedKME,
    running_server,
)

# ---------------------------------------------------------------------------
# Public constants
# ---------------------------------------------------------------------------

MAGIC = b"QPE1"
ENVELOPE_VERSION = 1

MODE_CLASSIC_RSA_AES = "classic_rsa_aes"
MODE_PQC_ONLY = "pqc_only"
MODE_QKD014_ONLY = "qkd014_only"
MODE_HYBRID_QKD_PQC = "hybrid_qkd_pqc"

MODES: tuple[str, ...] = (
    MODE_CLASSIC_RSA_AES,
    MODE_PQC_ONLY,
    MODE_QKD014_ONLY,
    MODE_HYBRID_QKD_PQC,
)
NON_QKD_MODES: tuple[str, ...] = (MODE_CLASSIC_RSA_AES, MODE_PQC_ONLY)
QKD_MODES: tuple[str, ...] = (MODE_QKD014_ONLY, MODE_HYBRID_QKD_PQC)

POLICY_FAIL_CLOSED = "fail_closed"
POLICY_GRACEFUL_FAILOVER = "graceful_failover"
POLICIES: tuple[str, ...] = (POLICY_FAIL_CLOSED, POLICY_GRACEFUL_FAILOVER)

ALLOWED_GRADES: tuple[str, ...] = ("G0", "G1", "G2")
DEFAULT_GRADE = "G1"
DEFAULT_CONTEXT = "open_qkd_pqc_e2e/m1/bench"

KDF_PROTOCOL = "open_qkd_pqc_e2e/v1"
AES_KEY_BYTES = 32
QKD_KEY_BYTES = 32
PAYLOAD_NONCE_BYTES = 12
WRAP_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
FRAMING_BYTES = 22  # magic(4)+version(1)+6 length prefixes(4+4+1+4+4)
MLKEM768_SHARED_SECRET_BYTES = 32

_KEM_LABELS: dict[str, str] = {
    MODE_CLASSIC_RSA_AES: "RSA-2048-OAEP-SHA256",
    MODE_PQC_ONLY: "ML-KEM-768",
    MODE_QKD014_ONLY: "ETSI-GS-QKD-014-256",
    MODE_HYBRID_QKD_PQC: "ETSI-GS-QKD-014-256+ML-KEM-768",
}
_KDF_LABELS: dict[str, str] = {
    MODE_CLASSIC_RSA_AES: "none",
    MODE_PQC_ONLY: "HKDF-SHA-256",
    MODE_QKD014_ONLY: "HKDF-SHA-256",
    MODE_HYBRID_QKD_PQC: "HKDF-SHA-256",
}
_HEADER_FIELDS: tuple[str, ...] = (
    "v",
    "mode",
    "key_id",
    "grade",
    "context",
    "kem",
    "kdf",
    "aead",
    "fallback_from",
    "fallback_reason",
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PipelineError(Exception):
    """Base class for all fail-closed pipeline errors."""


class EnvelopeFormatError(PipelineError):
    """Malformed, truncated, trailing-byte or schema-invalid envelope."""


class BindingError(PipelineError):
    """Header binding check failed."""


class ModeBindingError(BindingError):
    """Effective envelope mode does not match the expected mode."""


class KeyBindingError(BindingError):
    """``key_ID`` in the envelope does not match the expected value."""


class ContextBindingError(BindingError):
    """KDF/header context does not match the expected value."""


class GradeBindingError(BindingError):
    """Security grade does not match the expected value."""


class DecryptionError(PipelineError):
    """AEAD / RSA-OAEP / KEM unwrap or payload authentication failed."""


class BackendUnavailableError(PipelineError):
    """Requested ML-KEM-768 software backend is unavailable."""


class QKDUnavailableError(PipelineError):
    """QKD key acquisition or retrieval failed (503, outage, transport...)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "qkd_unavailable",
        status: Optional[int] = None,
        operation: str = "",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.status = status
        self.operation = operation


class QKDFailClosedError(QKDUnavailableError):
    """QKD was required but unavailable and policy refused to continue."""

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        status: Optional[int] = None,
        mode: str,
        policy: str,
        fallback_available: bool,
    ) -> None:
        super().__init__(message, reason=reason, status=status, operation="encrypt")
        self.mode = mode
        self.policy = policy
        self.fallback_available = fallback_available


# ---------------------------------------------------------------------------
# Canonical header and KDF helpers
# ---------------------------------------------------------------------------


def _validate_mode(mode: str) -> None:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")


def _validate_grade(grade: str) -> None:
    if grade not in ALLOWED_GRADES:
        raise ValueError(f"unknown grade {grade!r}; expected one of {ALLOWED_GRADES}")


def _validate_context(context: str) -> None:
    if not isinstance(context, str) or not context:
        raise ValueError("context must be a non-empty string")


def canonical_header_bytes(header: Mapping[str, Any]) -> bytes:
    """Return deterministic canonical JSON bytes for an envelope header."""
    return json.dumps(
        dict(header), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _make_header(
    effective_mode: str,
    *,
    key_id: str = "",
    grade: str = DEFAULT_GRADE,
    context: str = DEFAULT_CONTEXT,
    fallback_from: str = "",
    fallback_reason: str = "",
) -> dict[str, Any]:
    _validate_mode(effective_mode)
    _validate_grade(grade)
    _validate_context(context)
    if not isinstance(key_id, str):
        raise ValueError("key_id must be a string")
    if fallback_from and fallback_from not in MODES:
        raise ValueError(f"invalid fallback_from {fallback_from!r}")
    if not isinstance(fallback_reason, str):
        raise ValueError("fallback_reason must be a string")
    return {
        "v": ENVELOPE_VERSION,
        "mode": effective_mode,
        "key_id": key_id,
        "grade": grade,
        "context": context,
        "kem": _KEM_LABELS[effective_mode],
        "kdf": _KDF_LABELS[effective_mode],
        "aead": "AES-256-GCM",
        "fallback_from": fallback_from,
        "fallback_reason": fallback_reason,
    }


def _validate_header(header: Any) -> None:
    if not isinstance(header, dict):
        raise EnvelopeFormatError("header must be a JSON object")
    missing = [field for field in _HEADER_FIELDS if field not in header]
    if missing:
        raise EnvelopeFormatError(f"header is missing fields: {missing}")
    if type(header["v"]) is not int or header["v"] != ENVELOPE_VERSION:
        raise EnvelopeFormatError("unsupported envelope header version")
    for field in ("mode", "key_id", "grade", "context", "kem", "kdf", "aead",
                  "fallback_from", "fallback_reason"):
        if not isinstance(header[field], str):
            raise EnvelopeFormatError(f"header field {field!r} must be a string")
    mode = header["mode"]
    if mode not in MODES:
        raise EnvelopeFormatError(f"unknown header mode {mode!r}")
    if header["grade"] not in ALLOWED_GRADES:
        raise EnvelopeFormatError(f"unknown header grade {header['grade']!r}")
    if not header["context"]:
        raise EnvelopeFormatError("header context must be non-empty")
    if mode in QKD_MODES and not header["key_id"]:
        raise EnvelopeFormatError(f"mode {mode} requires a non-empty key_id")
    if mode in NON_QKD_MODES and header["key_id"] != "":
        raise EnvelopeFormatError(f"mode {mode} must not carry a key_id")
    if header["fallback_from"] and header["fallback_from"] not in MODES:
        raise EnvelopeFormatError("invalid fallback_from in header")


def build_kdf_info(header: Mapping[str, Any]) -> bytes:
    """Build canonical HKDF ``info`` binding mode, key_ID, grade and context."""
    info = {
        "proto": KDF_PROTOCOL,
        "mode": header["mode"],
        "key_ID": header["key_id"],
        "grade": header["grade"],
        "context": header["context"],
    }
    return json.dumps(
        info, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_BYTES,
        salt=salt,
        info=info,
    ).derive(ikm)


def _xor_equal_length(a: bytes, b: bytes, *, label: str) -> bytes:
    if len(a) != len(b):
        raise PipelineError(
            f"{label} length mismatch: {len(a)} bytes vs {len(b)} bytes"
        )
    return bytes(x ^ y for x, y in zip(a, b))


def derive_kek_pqc_only(
    shared_secret: bytes, kem_ciphertext: bytes, header: Mapping[str, Any]
) -> bytes:
    """HKDF-SHA256(salt=SHA256(kem_ct), ikm=ML-KEM shared secret)."""
    if len(shared_secret) != MLKEM768_SHARED_SECRET_BYTES:
        raise PipelineError("unexpected ML-KEM shared-secret length")
    if not kem_ciphertext:
        raise PipelineError("missing ML-KEM ciphertext")
    salt = hashlib.sha256(kem_ciphertext).digest()
    return _hkdf_sha256(shared_secret, salt, build_kdf_info(header))


def derive_kek_qkd014_only(qkd_key: bytes, header: Mapping[str, Any]) -> bytes:
    """HKDF-SHA256(salt=domain-separation digest, ikm=QKD key)."""
    if len(qkd_key) != QKD_KEY_BYTES:
        raise PipelineError("unexpected QKD key length")
    salt = hashlib.sha256(
        b"open_qkd_pqc_e2e/v1|qkd014_only|hkdf-salt"
    ).digest()
    return _hkdf_sha256(qkd_key, salt, build_kdf_info(header))


def derive_kek_hybrid(
    qkd_key: bytes,
    shared_secret: bytes,
    kem_ciphertext: bytes,
    header: Mapping[str, Any],
) -> bytes:
    """Hybrid KEK: HKDF-SHA256 over QKD_key XOR ML-KEM shared_secret.

    Both 256-bit shares are length-checked and XOR-combined; the HKDF salt is
    ``SHA-256(kem_ciphertext)`` and ``info`` binds protocol, mode, key_ID,
    grade and caller context.  Both shares are required for decryption.
    """
    if len(qkd_key) != QKD_KEY_BYTES:
        raise PipelineError("unexpected QKD key length")
    if len(shared_secret) != MLKEM768_SHARED_SECRET_BYTES:
        raise PipelineError("unexpected ML-KEM shared-secret length")
    if not kem_ciphertext:
        raise PipelineError("missing ML-KEM ciphertext")
    combined = _xor_equal_length(qkd_key, shared_secret, label="hybrid share")
    salt = hashlib.sha256(kem_ciphertext).digest()
    return _hkdf_sha256(combined, salt, build_kdf_info(header))


# ---------------------------------------------------------------------------
# ML-KEM-768 software backends
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KEMKeyPair:
    """Opaque backend key objects plus the serialized public key."""

    public: Any
    private: Any
    public_bytes: bytes


class KEMBackend:
    """Minimal ML-KEM-768 backend interface."""

    name = "abstract"

    def generate_keypair(self) -> KEMKeyPair:  # pragma: no cover - interface
        raise NotImplementedError

    def encapsulate(self, public: Any) -> tuple[bytes, bytes]:  # pragma: no cover
        raise NotImplementedError

    def decapsulate(self, private: Any, ciphertext: bytes) -> bytes:  # pragma: no cover
        raise NotImplementedError


class CryptographyMLKEM768Backend(KEMBackend):
    """ML-KEM-768 from ``cryptography.hazmat.primitives.asymmetric.mlkem``."""

    name = "cryptography-ml-kem-768"

    def __init__(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric import mlkem
        except Exception as exc:  # pragma: no cover - depends on library version
            raise BackendUnavailableError(
                "cryptography ML-KEM-768 module is unavailable"
            ) from exc
        self._mlkem = mlkem
        try:
            probe = mlkem.MLKEM768PrivateKey.generate()
            _ = probe.public_key().public_bytes_raw()
        except Exception as exc:  # pragma: no cover - OpenSSL capability probe
            raise BackendUnavailableError(
                "cryptography/OpenSSL backend does not support ML-KEM-768"
            ) from exc

    def generate_keypair(self) -> KEMKeyPair:
        private = self._mlkem.MLKEM768PrivateKey.generate()
        public = private.public_key()
        return KEMKeyPair(
            public=public,
            private=private,
            public_bytes=bytes(public.public_bytes_raw()),
        )

    def encapsulate(self, public: Any) -> tuple[bytes, bytes]:
        shared_secret, ciphertext = public.encapsulate()
        return bytes(shared_secret), bytes(ciphertext)

    def decapsulate(self, private: Any, ciphertext: bytes) -> bytes:
        return bytes(private.decapsulate(ciphertext))


class KyberPyMLKEM768Backend(KEMBackend):
    """Pure-Python ML-KEM-768 from the optional ``kyber-py`` package."""

    name = "kyber-py-ml-kem-768"

    def __init__(self) -> None:
        try:
            from kyber_py.ml_kem import ML_KEM_768
        except Exception as exc:
            raise BackendUnavailableError(
                "kyber-py is not installed; install kyber-py>=1.2.0"
            ) from exc
        self._ml_kem = ML_KEM_768

    def generate_keypair(self) -> KEMKeyPair:
        public_key, private_key = self._ml_kem.keygen()
        return KEMKeyPair(
            public=bytes(public_key),
            private=bytes(private_key),
            public_bytes=bytes(public_key),
        )

    def encapsulate(self, public: Any) -> tuple[bytes, bytes]:
        shared_secret, ciphertext = self._ml_kem.encaps(public)
        return bytes(shared_secret), bytes(ciphertext)

    def decapsulate(self, private: Any, ciphertext: bytes) -> bytes:
        return bytes(self._ml_kem.decaps(private, ciphertext))


_BACKEND_ALIASES = {
    "auto": "auto",
    "cryptography": "cryptography",
    "cryptography-ml-kem-768": "cryptography",
    "kyber-py": "kyber-py",
    "kyber_py": "kyber-py",
    "kyber-py-ml-kem-768": "kyber-py",
}


def resolve_kem_backend(name: Union[str, KEMBackend] = "auto") -> KEMBackend:
    """Resolve ``auto`` / ``cryptography`` / ``kyber-py`` to a backend instance.

    ``auto`` prefers ``cryptography`` native ML-KEM-768 (matching DESIGN.md
    §5.1) and falls back to pure-Python ``kyber-py`` when the OpenSSL build or
    cryptography version lacks ML-KEM.
    """
    if isinstance(name, KEMBackend):
        return name
    key = str(name).strip().lower()
    if key not in _BACKEND_ALIASES:
        raise ValueError(
            f"unknown kem backend {name!r}; expected auto, cryptography or kyber-py"
        )
    canonical = _BACKEND_ALIASES[key]
    if canonical == "cryptography":
        return CryptographyMLKEM768Backend()
    if canonical == "kyber-py":
        return KyberPyMLKEM768Backend()
    errors: list[str] = []
    for cls in (CryptographyMLKEM768Backend, KyberPyMLKEM768Backend):
        try:
            return cls()
        except BackendUnavailableError as exc:
            errors.append(f"{cls.name}: {exc}")
    raise BackendUnavailableError(
        "no ML-KEM-768 backend available (" + "; ".join(errors) + ")"
    )


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


def _u32(value: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFF:
        raise EnvelopeFormatError(f"length {value} does not fit in u32")
    return value.to_bytes(4, "big")


def _read_u32(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(data):
        raise EnvelopeFormatError("truncated envelope while reading u32")
    return int.from_bytes(data[pos:pos + 4], "big"), pos + 4


def _read_bytes(data: bytes, pos: int, length: int, *, what: str) -> tuple[bytes, int]:
    if length < 0 or pos + length > len(data):
        raise EnvelopeFormatError(f"truncated envelope while reading {what}")
    return data[pos:pos + length], pos + length


@dataclass(frozen=True)
class Envelope:
    """Version-1 binary envelope with canonical JSON header and raw fields."""

    header_bytes: bytes
    kem_ciphertext: bytes
    wrap_nonce: bytes
    wrapped_key: bytes
    payload_nonce: bytes
    ciphertext: bytes

    @property
    def header(self) -> dict[str, Any]:
        try:
            parsed = json.loads(self.header_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EnvelopeFormatError("header is not valid UTF-8 JSON") from exc
        _validate_header(parsed)
        return parsed

    @property
    def mode(self) -> str:
        return self.header["mode"]

    @property
    def key_id(self) -> str:
        return self.header["key_id"]

    def to_bytes(self) -> bytes:
        if len(self.wrap_nonce) > 255:
            raise EnvelopeFormatError("wrap_nonce is too long")
        if len(self.payload_nonce) != PAYLOAD_NONCE_BYTES:
            raise EnvelopeFormatError("payload_nonce must be 12 bytes")
        if not self.wrapped_key:
            raise EnvelopeFormatError("wrapped_key must be non-empty")
        if len(self.ciphertext) < GCM_TAG_BYTES:
            raise EnvelopeFormatError("ciphertext must include a GCM tag")
        parts = [
            MAGIC,
            bytes([ENVELOPE_VERSION]),
            _u32(len(self.header_bytes)),
            self.header_bytes,
            _u32(len(self.kem_ciphertext)),
            self.kem_ciphertext,
            bytes([len(self.wrap_nonce)]),
            self.wrap_nonce,
            _u32(len(self.wrapped_key)),
            self.wrapped_key,
            self.payload_nonce,
            _u32(len(self.ciphertext)),
            self.ciphertext,
        ]
        return b"".join(parts)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Envelope":
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("envelope data must be bytes")
        data = bytes(data)
        if len(data) < 5:
            raise EnvelopeFormatError("envelope is too short")
        if data[:4] != MAGIC:
            raise EnvelopeFormatError("bad envelope magic")
        if data[4] != ENVELOPE_VERSION:
            raise EnvelopeFormatError("unsupported envelope version")
        pos = 5
        header_len, pos = _read_u32(data, pos)
        header_bytes, pos = _read_bytes(data, pos, header_len, what="header")
        kem_len, pos = _read_u32(data, pos)
        kem_ciphertext, pos = _read_bytes(data, pos, kem_len, what="kem ciphertext")
        if pos >= len(data):
            raise EnvelopeFormatError("truncated envelope while reading wrap nonce length")
        wrap_nonce_len = data[pos]
        pos += 1
        wrap_nonce, pos = _read_bytes(data, pos, wrap_nonce_len, what="wrap nonce")
        wrapped_key_len, pos = _read_u32(data, pos)
        wrapped_key, pos = _read_bytes(data, pos, wrapped_key_len, what="wrapped key")
        payload_nonce, pos = _read_bytes(
            data, pos, PAYLOAD_NONCE_BYTES, what="payload nonce"
        )
        ciphertext_len, pos = _read_u32(data, pos)
        ciphertext, pos = _read_bytes(data, pos, ciphertext_len, what="ciphertext")
        if pos != len(data):
            raise EnvelopeFormatError("trailing bytes after envelope")
        if len(wrapped_key) == 0:
            raise EnvelopeFormatError("empty wrapped key")
        if len(ciphertext) < GCM_TAG_BYTES:
            raise EnvelopeFormatError("ciphertext is shorter than GCM tag")
        env = cls(
            header_bytes=header_bytes,
            kem_ciphertext=kem_ciphertext,
            wrap_nonce=wrap_nonce,
            wrapped_key=wrapped_key,
            payload_nonce=payload_nonce,
            ciphertext=ciphertext,
        )
        _validate_header(env.header)
        return env

    def size_accounting(self) -> dict[str, int]:
        """Return an exact byte-level breakdown of the serialized envelope."""
        raw_len = len(self.to_bytes())
        payload_ciphertext_bytes = len(self.ciphertext) - GCM_TAG_BYTES
        total_accounted = (
            FRAMING_BYTES
            + len(self.header_bytes)
            + len(self.kem_ciphertext)
            + len(self.wrap_nonce)
            + len(self.wrapped_key)
            + len(self.payload_nonce)
            + len(self.ciphertext)
        )
        return {
            "framing_bytes": FRAMING_BYTES,
            "header_bytes": len(self.header_bytes),
            "kem_ciphertext_bytes": len(self.kem_ciphertext),
            "wrap_nonce_bytes": len(self.wrap_nonce),
            "wrapped_key_bytes": len(self.wrapped_key),
            "payload_nonce_bytes": len(self.payload_nonce),
            "payload_ciphertext_bytes": payload_ciphertext_bytes,
            "gcm_tag_bytes": GCM_TAG_BYTES,
            "envelope_bytes": raw_len,
            "overhead_bytes": raw_len - payload_ciphertext_bytes,
            "total_accounted_bytes": total_accounted,
        }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------


def _transport_reason(exc: BaseException) -> str:
    text = str(exc).lower()
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "qkd_timeout"
    if "timed out" in text or "timeout" in text:
        return "qkd_timeout"
    return "qkd_transport_error"


class PQCE2EPipeline:
    """Single-host M1 transport -> storage envelope-encryption pipeline.

    A single instance holds the recipient ML-KEM-768 key pair, an RSA-2048
    key pair (for the classic baseline), and optional ETSI GS QKD 014 KME
    clients.  In the M1 model the same object plays the sender/encryptor and
    storage/decryptor roles over the simulated KME; the QKD key is acquired
    with master ``enc_keys`` and retrieved with slave ``dec_keys`` exactly as
    in ETSI GS QKD 014 §5.3–5.4.
    """

    def __init__(
        self,
        kme_client: Optional[KME014Client] = None,
        *,
        slave_kme_client: Optional[KME014Client] = None,
        kem_backend: Union[str, KEMBackend] = "auto",
        rsa_key_size: int = 2048,
    ) -> None:
        if rsa_key_size != 2048:
            raise ValueError("M1 classic baseline fixes RSA-2048")
        self.kme = kme_client
        self.slave_kme = slave_kme_client if slave_kme_client is not None else kme_client
        self.kem = resolve_kem_backend(kem_backend)
        self._kem_keypair = self.kem.generate_keypair()
        self._rsa_private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=rsa_key_size
        )
        self._rsa_public_key = self._rsa_private_key.public_key()

    # -- public properties -------------------------------------------------

    @property
    def kem_backend_name(self) -> str:
        return self.kem.name

    @property
    def kem_public_bytes(self) -> bytes:
        return self._kem_keypair.public_bytes

    # -- QKD transport helpers --------------------------------------------

    @staticmethod
    def _kme_error_reason(err: KME014ClientError, operation: str) -> str:
        payload = err.payload if isinstance(err.payload, dict) else {}
        message = str(payload.get("message", ""))
        if err.status == 503:
            if "insufficient keys" in message:
                return "qkd_insufficient_keys"
            if "outage" in message or "unavailable" in message:
                return "qkd_kme_outage"
            return "qkd_kme_503"
        if err.status == 400:
            return "qkd_key_not_found" if operation == "dec_keys" else "qkd_bad_request"
        if err.status == 401:
            return "qkd_unauthorized"
        return f"qkd_http_{err.status}"

    def _acquire_qkd_key(self) -> tuple[bytes, str]:
        """Master side: ETSI GS QKD 014 ``enc_keys`` with number=1."""
        if self.kme is None:
            raise QKDUnavailableError(
                "KME client is not configured",
                reason="qkd_kme_not_configured",
                operation="enc_keys",
            )
        try:
            response = self.kme.enc_keys(number=1)
        except KME014ClientError as exc:
            raise QKDUnavailableError(
                str(exc),
                reason=self._kme_error_reason(exc, "enc_keys"),
                status=exc.status,
                operation="enc_keys",
            ) from exc
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise QKDUnavailableError(
                f"KME transport error: {exc}",
                reason=_transport_reason(exc),
                operation="enc_keys",
            ) from exc
        items = response.get("keys") if isinstance(response, dict) else None
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            raise QKDUnavailableError(
                "malformed enc_keys response",
                reason="qkd_malformed_response",
                operation="enc_keys",
            )
        key_id = items[0].get("key_ID")
        key_b64 = items[0].get("key")
        if not isinstance(key_id, str) or not key_id or not isinstance(key_b64, str):
            raise QKDUnavailableError(
                "malformed enc_keys key container",
                reason="qkd_malformed_response",
                operation="enc_keys",
            )
        try:
            key = base64.b64decode(key_b64, validate=True)
        except Exception as exc:
            raise QKDUnavailableError(
                "invalid base64 QKD key",
                reason="qkd_malformed_response",
                operation="enc_keys",
            ) from exc
        if len(key) != QKD_KEY_BYTES:
            raise QKDUnavailableError(
                f"unexpected QKD key size: {len(key)} bytes",
                reason="qkd_unexpected_key_size",
                operation="enc_keys",
            )
        return key, key_id

    def _retrieve_qkd_key(self, key_id: str) -> bytes:
        """Slave side: ETSI GS QKD 014 ``dec_keys`` for one key_ID."""
        if self.slave_kme is None:
            raise QKDUnavailableError(
                "slave KME client is not configured",
                reason="qkd_kme_not_configured",
                operation="dec_keys",
            )
        try:
            response = self.slave_kme.dec_keys([key_id])
        except KME014ClientError as exc:
            raise QKDUnavailableError(
                str(exc),
                reason=self._kme_error_reason(exc, "dec_keys"),
                status=exc.status,
                operation="dec_keys",
            ) from exc
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise QKDUnavailableError(
                f"KME transport error: {exc}",
                reason=_transport_reason(exc),
                operation="dec_keys",
            ) from exc
        items = response.get("keys") if isinstance(response, dict) else None
        if not isinstance(items, list) or not items or not isinstance(items[0], dict):
            raise QKDUnavailableError(
                "malformed dec_keys response",
                reason="qkd_malformed_response",
                operation="dec_keys",
            )
        item = next(
            (entry for entry in items if entry.get("key_ID") == key_id), items[0]
        )
        if item.get("key_ID") != key_id or not isinstance(item.get("key"), str):
            raise QKDUnavailableError(
                "dec_keys response does not match requested key_ID",
                reason="qkd_malformed_response",
                operation="dec_keys",
            )
        try:
            key = base64.b64decode(item["key"], validate=True)
        except Exception as exc:
            raise QKDUnavailableError(
                "invalid base64 QKD key",
                reason="qkd_malformed_response",
                operation="dec_keys",
            ) from exc
        if len(key) != QKD_KEY_BYTES:
            raise QKDUnavailableError(
                f"unexpected QKD key size: {len(key)} bytes",
                reason="qkd_unexpected_key_size",
                operation="dec_keys",
            )
        return key

    # -- encryption --------------------------------------------------------

    def encrypt(
        self,
        plaintext: bytes,
        mode: str,
        *,
        grade: str = DEFAULT_GRADE,
        context: str = DEFAULT_CONTEXT,
        qkd_policy: str = POLICY_FAIL_CLOSED,
    ) -> Envelope:
        """Envelope-encrypt ``plaintext`` with one of the four M1 modes.

        ``qkd_policy`` applies only when a QKD-014 key is required and KME
        acquisition fails: ``fail_closed`` raises :class:`QKDFailClosedError`;
        ``graceful_failover`` lets ``hybrid_qkd_pqc`` degrade to ``pqc_only``
        (recorded in the authenticated header) and still fails closed for
        ``qkd014_only`` because it has no PQC share.
        """
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes")
        plaintext = bytes(plaintext)
        _validate_mode(mode)
        _validate_grade(grade)
        _validate_context(context)
        if qkd_policy not in POLICIES:
            raise ValueError(f"unknown qkd_policy {qkd_policy!r}")

        if mode in NON_QKD_MODES:
            return self._encrypt_effective(
                plaintext, mode, grade=grade, context=context
            )

        try:
            qkd_key, key_id = self._acquire_qkd_key()
        except QKDUnavailableError as err:
            fallback_available = mode == MODE_HYBRID_QKD_PQC
            if qkd_policy == POLICY_GRACEFUL_FAILOVER and fallback_available:
                return self._encrypt_effective(
                    plaintext,
                    MODE_PQC_ONLY,
                    grade=grade,
                    context=context,
                    fallback_from=mode,
                    fallback_reason=err.reason,
                )
            raise QKDFailClosedError(
                f"QKD unavailable for mode={mode} policy={qkd_policy}: {err}",
                reason=err.reason,
                status=err.status,
                mode=mode,
                policy=qkd_policy,
                fallback_available=fallback_available,
            ) from err

        return self._encrypt_effective(
            plaintext,
            mode,
            grade=grade,
            context=context,
            key_id=key_id,
            qkd_key=qkd_key,
        )

    def _encrypt_effective(
        self,
        plaintext: bytes,
        effective_mode: str,
        *,
        grade: str,
        context: str,
        key_id: str = "",
        qkd_key: Optional[bytes] = None,
        fallback_from: str = "",
        fallback_reason: str = "",
    ) -> Envelope:
        header = _make_header(
            effective_mode,
            key_id=key_id,
            grade=grade,
            context=context,
            fallback_from=fallback_from,
            fallback_reason=fallback_reason,
        )
        header_bytes = canonical_header_bytes(header)

        dek = secrets.token_bytes(AES_KEY_BYTES)
        payload_nonce = secrets.token_bytes(PAYLOAD_NONCE_BYTES)
        ciphertext = AESGCM(dek).encrypt(payload_nonce, plaintext, header_bytes)

        kem_ciphertext = b""
        wrap_nonce = b""
        if effective_mode == MODE_CLASSIC_RSA_AES:
            wrapped_key = self._rsa_public_key.encrypt(
                dek,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=header_bytes,
                ),
            )
        elif effective_mode == MODE_PQC_ONLY:
            shared_secret, kem_ciphertext = self.kem.encapsulate(
                self._kem_keypair.public
            )
            kek = derive_kek_pqc_only(shared_secret, kem_ciphertext, header)
            wrap_nonce = secrets.token_bytes(WRAP_NONCE_BYTES)
            wrapped_key = AESGCM(kek).encrypt(wrap_nonce, dek, header_bytes)
        elif effective_mode == MODE_QKD014_ONLY:
            if qkd_key is None or not key_id:
                raise PipelineError("qkd014_only requires a QKD key and key_ID")
            kek = derive_kek_qkd014_only(qkd_key, header)
            wrap_nonce = secrets.token_bytes(WRAP_NONCE_BYTES)
            wrapped_key = AESGCM(kek).encrypt(wrap_nonce, dek, header_bytes)
        elif effective_mode == MODE_HYBRID_QKD_PQC:
            if qkd_key is None or not key_id:
                raise PipelineError("hybrid_qkd_pqc requires a QKD key and key_ID")
            shared_secret, kem_ciphertext = self.kem.encapsulate(
                self._kem_keypair.public
            )
            kek = derive_kek_hybrid(qkd_key, shared_secret, kem_ciphertext, header)
            wrap_nonce = secrets.token_bytes(WRAP_NONCE_BYTES)
            wrapped_key = AESGCM(kek).encrypt(wrap_nonce, dek, header_bytes)
        else:  # pragma: no cover - validated above
            raise ValueError(f"unsupported effective mode {effective_mode!r}")

        return Envelope(
            header_bytes=header_bytes,
            kem_ciphertext=kem_ciphertext,
            wrap_nonce=wrap_nonce,
            wrapped_key=wrapped_key,
            payload_nonce=payload_nonce,
            ciphertext=ciphertext,
        )

    # -- decryption --------------------------------------------------------

    def decrypt(
        self,
        envelope: Union[Envelope, bytes, bytearray],
        *,
        expected_mode: Optional[str] = None,
        expected_key_id: Optional[str] = None,
        expected_context: Optional[str] = None,
        expected_grade: Optional[str] = None,
    ) -> bytes:
        """Authenticate and decrypt an envelope; every check fails closed."""
        if isinstance(envelope, Envelope):
            raw = envelope.to_bytes()
        elif isinstance(envelope, (bytes, bytearray)):
            raw = bytes(envelope)
        else:
            raise TypeError("envelope must be Envelope or bytes")
        env = Envelope.from_bytes(raw)
        header = env.header
        header_bytes = env.header_bytes
        mode = header["mode"]
        key_id = header["key_id"]

        if expected_mode is not None and mode != expected_mode:
            raise ModeBindingError(
                f"envelope mode {mode!r} does not match expected {expected_mode!r}"
            )
        if expected_context is not None and header["context"] != expected_context:
            raise ContextBindingError("envelope context does not match expected context")
        if expected_key_id is not None and key_id != expected_key_id:
            raise KeyBindingError("envelope key_ID does not match expected key_ID")
        if expected_grade is not None and header["grade"] != expected_grade:
            raise GradeBindingError("envelope grade does not match expected grade")

        if mode == MODE_CLASSIC_RSA_AES:
            if env.kem_ciphertext or env.wrap_nonce:
                raise EnvelopeFormatError(
                    "classic_rsa_aes envelope must not carry KEM ciphertext or wrap nonce"
                )
            try:
                dek = self._rsa_private_key.decrypt(
                    env.wrapped_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=header_bytes,
                    ),
                )
            except Exception as exc:
                raise DecryptionError("RSA-OAEP key unwrap failed") from exc
        else:
            if len(env.wrap_nonce) != WRAP_NONCE_BYTES:
                raise EnvelopeFormatError("invalid AEAD wrap nonce length")
            if mode == MODE_PQC_ONLY:
                if not env.kem_ciphertext:
                    raise EnvelopeFormatError("pqc_only envelope lacks KEM ciphertext")
                try:
                    shared_secret = self.kem.decapsulate(
                        self._kem_keypair.private, env.kem_ciphertext
                    )
                except Exception as exc:
                    raise DecryptionError("ML-KEM decapsulation failed") from exc
                kek = derive_kek_pqc_only(
                    shared_secret, env.kem_ciphertext, header
                )
            elif mode == MODE_QKD014_ONLY:
                if env.kem_ciphertext:
                    raise EnvelopeFormatError(
                        "qkd014_only envelope must not carry KEM ciphertext"
                    )
                qkd_key = self._retrieve_qkd_key(key_id)
                kek = derive_kek_qkd014_only(qkd_key, header)
            elif mode == MODE_HYBRID_QKD_PQC:
                if not env.kem_ciphertext:
                    raise EnvelopeFormatError("hybrid envelope lacks KEM ciphertext")
                qkd_key = self._retrieve_qkd_key(key_id)
                try:
                    shared_secret = self.kem.decapsulate(
                        self._kem_keypair.private, env.kem_ciphertext
                    )
                except Exception as exc:
                    raise DecryptionError("ML-KEM decapsulation failed") from exc
                kek = derive_kek_hybrid(
                    qkd_key, shared_secret, env.kem_ciphertext, header
                )
            else:  # pragma: no cover - validated by header
                raise EnvelopeFormatError(f"unsupported mode {mode!r}")
            try:
                dek = AESGCM(kek).decrypt(
                    env.wrap_nonce, env.wrapped_key, header_bytes
                )
            except InvalidTag as exc:
                raise DecryptionError("key unwrap authentication failed") from exc
            except Exception as exc:
                raise DecryptionError("key unwrap failed") from exc

        if len(dek) != AES_KEY_BYTES:
            raise DecryptionError("unwrapped DEK has invalid length")
        try:
            return AESGCM(dek).decrypt(
                env.payload_nonce, env.ciphertext, header_bytes
            )
        except InvalidTag as exc:
            raise DecryptionError("payload authentication failed") from exc
        except Exception as exc:
            raise DecryptionError("payload decryption failed") from exc


# ---------------------------------------------------------------------------
# Deterministic payloads and invariant checks
# ---------------------------------------------------------------------------


def deterministic_payload(seed: int, label: str, size: int) -> bytes:
    """Deterministic synthetic payload for reproducible benchmark inputs."""
    if size < 0:
        raise ValueError("size must be >= 0")
    material = f"{seed}|{label}|{size}".encode("utf-8")
    return hashlib.shake_256(material).digest(size)


def _flip_first_byte(data: bytes) -> bytes:
    if not data:
        raise ValueError("cannot flip byte of empty data")
    return bytes([data[0] ^ 0x01]) + data[1:]


def _flip_last_byte(data: bytes) -> bytes:
    if not data:
        raise ValueError("cannot flip byte of empty data")
    return data[:-1] + bytes([data[-1] ^ 0x01])


def run_invariant_checks(
    payload_sizes: Sequence[int],
    seed: int = 20261231,
    *,
    kem_backend: Union[str, KEMBackend] = "auto",
    grade: str = DEFAULT_GRADE,
    context: str = DEFAULT_CONTEXT,
) -> dict[str, Any]:
    """Run deterministic byte-level round-trip and size-accounting checks."""
    sizes = [int(size) for size in payload_sizes]
    if not sizes or any(size < 0 for size in sizes):
        raise ValueError("payload_sizes must be a non-empty list of non-negative ints")

    keys_needed = len(sizes) * len(QKD_MODES)
    initial_keys = max(64, keys_needed + 32)
    cfg = KMEConfig(
        key_rate_bps=0.0,
        initial_key_count=initial_keys,
        max_key_count=max(1024, initial_keys),
        max_key_per_request=128,
    )
    kme = SimulatedKME(cfg)
    rows: list[dict[str, Any]] = []
    with running_server(kme, latency_sleep=False) as srv:
        pipeline = PQCE2EPipeline(
            KME014Client(srv.base_url, timeout=2.0), kem_backend=kem_backend
        )
        for size in sizes:
            payload = deterministic_payload(seed, f"invariant|{size}", size)
            payload_sha = hashlib.sha256(payload).hexdigest()
            for mode in MODES:
                env = pipeline.encrypt(
                    payload,
                    mode,
                    grade=grade,
                    context=context,
                    qkd_policy=POLICY_FAIL_CLOSED,
                )
                raw = env.to_bytes()
                decrypted = pipeline.decrypt(
                    raw,
                    expected_mode=mode,
                    expected_context=context,
                    expected_grade=grade,
                )
                accounting = env.size_accounting()
                expected_accounting_total = (
                    accounting["framing_bytes"]
                    + accounting["payload_nonce_bytes"]
                    + accounting["header_bytes"]
                    + accounting["kem_ciphertext_bytes"]
                    + accounting["wrap_nonce_bytes"]
                    + accounting["wrapped_key_bytes"]
                    + len(env.ciphertext)
                )
                accounting_ok = (
                    accounting["total_accounted_bytes"] == len(raw)
                    and accounting["envelope_bytes"] == len(raw)
                    and accounting["overhead_bytes"] == len(raw) - len(payload)
                    and expected_accounting_total == len(raw)
                )
                header = env.header
                if mode in QKD_MODES:
                    key_id_ok = (
                        bool(header["key_id"]) and len(header["key_id"]) == 36
                    )
                    info = build_kdf_info(header).decode("utf-8")
                    kdf_ok = (
                        header["key_id"] in info
                        and context in info
                        and grade in info
                        and mode in info
                    )
                else:
                    key_id_ok = header["key_id"] == ""
                    if mode == MODE_CLASSIC_RSA_AES:
                        kdf_ok = True
                    else:
                        info = build_kdf_info(header).decode("utf-8")
                        kdf_ok = (
                            context in info
                            and grade in info
                            and mode in info
                        )
                rows.append(
                    {
                        "mode": mode,
                        "payload_size": size,
                        "envelope_bytes": len(raw),
                        "overhead_bytes": len(raw) - len(payload),
                        "overhead_pct": (
                            round((len(raw) - len(payload)) / len(payload) * 100.0, 6)
                            if payload
                            else None
                        ),
                        "payload_sha256": payload_sha,
                        "size_accounting": accounting,
                        "roundtrip_ok": bool(decrypted == payload),
                        "envelope_size_accounting_ok": bool(accounting_ok),
                        "key_id_binding_ok": bool(key_id_ok),
                        "kdf_context_binding_ok": bool(kdf_ok),
                    }
                )
    check_names = (
        "roundtrip_ok",
        "envelope_size_accounting_ok",
        "key_id_binding_ok",
        "kdf_context_binding_ok",
    )
    checks_total = len(rows) * len(check_names)
    checks_passed = sum(
        sum(1 for name in check_names if row[name]) for row in rows
    )
    return {
        "rows": rows,
        "checks_total": checks_total,
        "checks_passed": checks_passed,
        "all_passed": checks_passed == checks_total,
    }


# ---------------------------------------------------------------------------
# Fault/degradation and tamper suite
# ---------------------------------------------------------------------------


def _fault_row(
    scenario: str,
    mode: str,
    policy: str,
    expected: str,
    observed: str,
    reason: str,
    passed: bool,
) -> dict[str, Any]:
    return {
        "scenario": scenario,
        "mode": mode,
        "policy": policy,
        "expected": expected,
        "observed": observed,
        "reason": reason,
        "pass": bool(passed),
    }


def _run_exhaustion_scenario(
    mode: str,
    policy: str,
    *,
    kem_backend: Union[str, KEMBackend],
    payload: bytes,
    grade: str,
    context: str,
) -> dict[str, Any]:
    scenario = "qkd_key_exhaustion"
    if mode == MODE_HYBRID_QKD_PQC and policy == POLICY_GRACEFUL_FAILOVER:
        expected = "fallback_pqc_only"
    elif mode == MODE_QKD014_ONLY and policy == POLICY_GRACEFUL_FAILOVER:
        expected = "fail_closed_no_fallback"
    else:
        expected = "fail_closed"

    cfg = KMEConfig(
        key_rate_bps=0.0,
        initial_key_count=1,
        max_key_count=4,
        max_key_per_request=8,
    )
    kme = SimulatedKME(cfg)
    observed = "unexpected"
    reason = ""
    passed = False
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend=kem_backend)
        try:
            env1 = pipeline.encrypt(
                payload, mode, grade=grade, context=context, qkd_policy=policy
            )
            dec1_ok = (
                pipeline.decrypt(env1.to_bytes(), expected_mode=mode) == payload
            )
            try:
                env2 = pipeline.encrypt(
                    payload, mode, grade=grade, context=context, qkd_policy=policy
                )
                hdr = env2.header
                dec2_ok = pipeline.decrypt(env2.to_bytes()) == payload
                if (
                    hdr["mode"] == MODE_PQC_ONLY
                    and hdr["fallback_from"] == MODE_HYBRID_QKD_PQC
                    and hdr["fallback_reason"] == "qkd_insufficient_keys"
                ):
                    observed = "fallback_pqc_only"
                    reason = hdr["fallback_reason"]
                else:
                    observed = "unexpected_success"
                    reason = hdr["fallback_reason"]
                passed = dec1_ok and dec2_ok and observed == expected
            except QKDFailClosedError as exc:
                observed = (
                    "fail_closed_no_fallback"
                    if policy == POLICY_GRACEFUL_FAILOVER
                    and not exc.fallback_available
                    else "fail_closed"
                )
                reason = exc.reason
                passed = (
                    dec1_ok
                    and observed == expected
                    and reason == "qkd_insufficient_keys"
                )
        except Exception as exc:  # noqa: BLE001 - recorded as failed scenario
            observed = f"unexpected_{exc.__class__.__name__}"
            reason = getattr(exc, "reason", "")
            passed = False
        metrics = client.metrics()["metrics"]
        if metrics["enc_error_503_insufficient"] < 1:
            passed = False
            reason = (reason + "|missing_503_insufficient_counter").lstrip("|")
    return _fault_row(scenario, mode, policy, expected, observed, reason, passed)


def _run_kme_outage_scenarios(
    *,
    kem_backend: Union[str, KEMBackend],
    payload: bytes,
    grade: str,
    context: str,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    combos = (
        (MODE_HYBRID_QKD_PQC, POLICY_GRACEFUL_FAILOVER, "fallback_pqc_only"),
        (MODE_HYBRID_QKD_PQC, POLICY_FAIL_CLOSED, "fail_closed"),
        (MODE_QKD014_ONLY, POLICY_FAIL_CLOSED, "fail_closed"),
        (MODE_QKD014_ONLY, POLICY_GRACEFUL_FAILOVER, "fail_closed_no_fallback"),
        (MODE_PQC_ONLY, POLICY_FAIL_CLOSED, "success_pqc_unaffected"),
        (MODE_CLASSIC_RSA_AES, POLICY_FAIL_CLOSED, "success_classic_unaffected"),
    )
    cfg = KMEConfig(
        key_rate_bps=0.0,
        initial_key_count=8,
        max_key_count=16,
        max_key_per_request=8,
    )
    kme = SimulatedKME(cfg)
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend=kem_backend)
        client.fault(outage=True, duration_s=10.0)
        for mode, policy, expected in combos:
            reason = ""
            try:
                env = pipeline.encrypt(
                    payload, mode, grade=grade, context=context, qkd_policy=policy
                )
                hdr = env.header
                dec_ok = pipeline.decrypt(env.to_bytes()) == payload
                if mode == MODE_PQC_ONLY:
                    observed = "success_pqc_unaffected"
                    reason = "qkd_independent"
                    passed = dec_ok and hdr["mode"] == MODE_PQC_ONLY and hdr["fallback_from"] == ""
                elif mode == MODE_CLASSIC_RSA_AES:
                    observed = "success_classic_unaffected"
                    reason = "qkd_independent"
                    passed = dec_ok and hdr["mode"] == MODE_CLASSIC_RSA_AES and hdr["fallback_from"] == ""
                elif (
                    hdr["mode"] == MODE_PQC_ONLY
                    and hdr["fallback_from"] == MODE_HYBRID_QKD_PQC
                ):
                    observed = "fallback_pqc_only"
                    reason = hdr["fallback_reason"]
                    passed = (
                        dec_ok
                        and observed == expected
                        and reason == "qkd_kme_outage"
                    )
                else:
                    observed = "unexpected_success"
                    reason = hdr["fallback_reason"]
                    passed = False
            except QKDFailClosedError as exc:
                observed = (
                    "fail_closed_no_fallback"
                    if policy == POLICY_GRACEFUL_FAILOVER
                    and not exc.fallback_available
                    else "fail_closed"
                )
                reason = exc.reason
                passed = observed == expected and reason == "qkd_kme_outage"
            except Exception as exc:  # noqa: BLE001
                observed = f"unexpected_{exc.__class__.__name__}"
                reason = getattr(exc, "reason", "")
                passed = False
            rows.append(
                _fault_row(
                    "kme_outage", mode, policy, expected, observed, reason, passed
                )
            )

        # Recovery after the 10 s simulated outage expires.
        try:
            client.advance(10.0)
            env = pipeline.encrypt(
                payload,
                MODE_HYBRID_QKD_PQC,
                grade=grade,
                context=context,
                qkd_policy=POLICY_FAIL_CLOSED,
            )
            hdr = env.header
            dec_ok = pipeline.decrypt(env.to_bytes()) == payload
            observed = (
                "success_qkd"
                if hdr["mode"] == MODE_HYBRID_QKD_PQC and hdr["fallback_from"] == ""
                else "unexpected_success"
            )
            reason = "qkd_ok" if dec_ok and observed == "success_qkd" else "recovery_mismatch"
            passed = dec_ok and observed == "success_qkd" and reason == "qkd_ok"
        except Exception as exc:  # noqa: BLE001
            observed = f"unexpected_{exc.__class__.__name__}"
            reason = getattr(exc, "reason", "")
            passed = False
        rows.append(
            _fault_row(
                "kme_outage_recovery",
                MODE_HYBRID_QKD_PQC,
                POLICY_FAIL_CLOSED,
                "success_qkd",
                observed,
                reason,
                passed,
            )
        )
    return rows


def _run_link_down_scenario(
    policy: str,
    *,
    kem_backend: Union[str, KEMBackend],
    payload: bytes,
    grade: str,
    context: str,
) -> dict[str, Any]:
    scenario = "link_down_buffer_drain"
    expected = (
        "success_then_fallback_pqc_only"
        if policy == POLICY_GRACEFUL_FAILOVER
        else "success_then_fail_closed"
    )
    cfg = KMEConfig(
        key_rate_bps=256.0,  # 1 key/s at 256-bit; paused while link is down
        initial_key_count=1,
        max_key_count=4,
        max_key_per_request=8,
    )
    kme = SimulatedKME(cfg)
    observed = "unexpected"
    reason = ""
    passed = False
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend=kem_backend)
        try:
            client.fault(link_down=True, duration_s=60.0)
            status = client.status()
            link_down = (
                status.get("status_extension", {})
                .get("simulator", {})
                .get("link_up")
                is False
            )
            env1 = pipeline.encrypt(
                payload,
                MODE_HYBRID_QKD_PQC,
                grade=grade,
                context=context,
                qkd_policy=policy,
            )
            dec1_ok = (
                pipeline.decrypt(env1.to_bytes(), expected_mode=MODE_HYBRID_QKD_PQC)
                == payload
            )
            buffered_used = (
                env1.header["mode"] == MODE_HYBRID_QKD_PQC
                and bool(env1.header["key_id"])
            )
            try:
                env2 = pipeline.encrypt(
                    payload,
                    MODE_HYBRID_QKD_PQC,
                    grade=grade,
                    context=context,
                    qkd_policy=policy,
                )
                hdr = env2.header
                dec2_ok = pipeline.decrypt(env2.to_bytes()) == payload
                if (
                    hdr["mode"] == MODE_PQC_ONLY
                    and hdr["fallback_from"] == MODE_HYBRID_QKD_PQC
                ):
                    observed = "success_then_fallback_pqc_only"
                    reason = hdr["fallback_reason"]
                else:
                    observed = "unexpected_success"
                    reason = hdr["fallback_reason"]
                passed = (
                    link_down
                    and dec1_ok
                    and dec2_ok
                    and buffered_used
                    and observed == expected
                    and reason == "qkd_insufficient_keys"
                )
            except QKDFailClosedError as exc:
                observed = "success_then_fail_closed"
                reason = exc.reason
                passed = (
                    link_down
                    and dec1_ok
                    and buffered_used
                    and observed == expected
                    and reason == "qkd_insufficient_keys"
                )
        except Exception as exc:  # noqa: BLE001
            observed = f"unexpected_{exc.__class__.__name__}"
            reason = getattr(exc, "reason", "")
            passed = False
    return _fault_row(
        scenario, MODE_HYBRID_QKD_PQC, policy, expected, observed, reason, passed
    )


def _tamper_cases_for_mode(mode: str) -> list[str]:
    cases = [
        "corrupted_payload_ciphertext",
        "corrupted_wrapped_key",
        "truncated_envelope",
        "trailing_bytes",
        "expected_context_mismatch",
        "expected_key_id_mismatch",
        "tampered_header_context",
        "tampered_header_grade",
    ]
    if mode in (MODE_PQC_ONLY, MODE_HYBRID_QKD_PQC):
        cases.append("tampered_kem_ciphertext")
    if mode in QKD_MODES:
        cases.extend(["wrong_key_id_unknown", "swapped_key_id_valid"])
    return cases


def _run_tamper_case(
    pipeline: PQCE2EPipeline,
    mode: str,
    case: str,
    *,
    payload: bytes,
    grade: str,
    context: str,
) -> dict[str, Any]:
    try:
        env = pipeline.encrypt(
            payload, mode, grade=grade, context=context, qkd_policy=POLICY_FAIL_CLOSED
        )
        raw = env.to_bytes()
        if case == "corrupted_payload_ciphertext":
            mutated = replace(
                env, ciphertext=_flip_last_byte(env.ciphertext)
            ).to_bytes()
            pipeline.decrypt(mutated)
        elif case == "corrupted_wrapped_key":
            mutated = replace(
                env, wrapped_key=_flip_first_byte(env.wrapped_key)
            ).to_bytes()
            pipeline.decrypt(mutated)
        elif case == "truncated_envelope":
            pipeline.decrypt(raw[:-1])
        elif case == "trailing_bytes":
            pipeline.decrypt(raw + b"\x00")
        elif case == "expected_context_mismatch":
            pipeline.decrypt(raw, expected_context=context + "|mismatch")
        elif case == "expected_key_id_mismatch":
            pipeline.decrypt(
                raw, expected_key_id="00000000-0000-0000-0000-000000000000"
            )
        elif case == "tampered_header_context":
            header = env.header
            header["context"] = context + "|tampered"
            mutated = replace(
                env, header_bytes=canonical_header_bytes(header)
            ).to_bytes()
            pipeline.decrypt(mutated)
        elif case == "tampered_header_grade":
            header = env.header
            header["grade"] = "G0" if grade != "G0" else "G2"
            mutated = replace(
                env, header_bytes=canonical_header_bytes(header)
            ).to_bytes()
            pipeline.decrypt(mutated)
        elif case == "tampered_kem_ciphertext":
            mutated = replace(
                env, kem_ciphertext=_flip_first_byte(env.kem_ciphertext)
            ).to_bytes()
            pipeline.decrypt(mutated)
        elif case == "wrong_key_id_unknown":
            header = env.header
            header["key_id"] = "00000000-0000-0000-0000-000000000000"
            mutated = replace(
                env, header_bytes=canonical_header_bytes(header)
            ).to_bytes()
            pipeline.decrypt(mutated)
        elif case == "swapped_key_id_valid":
            env_other = pipeline.encrypt(
                payload, mode, grade=grade, context=context, qkd_policy=POLICY_FAIL_CLOSED
            )
            header = env.header
            header["key_id"] = env_other.header["key_id"]
            mutated = replace(
                env, header_bytes=canonical_header_bytes(header)
            ).to_bytes()
            pipeline.decrypt(mutated)
        else:  # pragma: no cover - internal invariant
            raise AssertionError(f"unknown tamper case {case!r}")
        return {
            "mode": mode,
            "case": case,
            "expected": "fail_closed",
            "observed": "UNEXPECTED_SUCCESS",
            "pass": False,
        }
    except PipelineError as exc:
        return {
            "mode": mode,
            "case": case,
            "expected": "fail_closed",
            "observed": exc.__class__.__name__,
            "pass": True,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "mode": mode,
            "case": case,
            "expected": "fail_closed",
            "observed": f"UNEXPECTED_{exc.__class__.__name__}",
            "pass": False,
        }


def run_fault_and_tamper_suite(
    *,
    kem_backend: Union[str, KEMBackend] = "auto",
    seed: int = 20261231,
    grade: str = DEFAULT_GRADE,
    context: str = DEFAULT_CONTEXT,
) -> dict[str, Any]:
    """Run deterministic degradation and tamper fail-closed checks.

    The returned dictionary contains only counts/outcomes/reason tokens (no
    ports, timestamps, key material or random identifiers), so two runs with
    the same parameters serialize to identical JSON.
    """
    _validate_grade(grade)
    _validate_context(context)
    payload = deterministic_payload(seed, "fault|payload", 256)
    fault_rows: list[dict[str, Any]] = []

    for mode in (MODE_HYBRID_QKD_PQC, MODE_QKD014_ONLY):
        for policy in (POLICY_FAIL_CLOSED, POLICY_GRACEFUL_FAILOVER):
            fault_rows.append(
                _run_exhaustion_scenario(
                    mode,
                    policy,
                    kem_backend=kem_backend,
                    payload=payload,
                    grade=grade,
                    context=context,
                )
            )

    fault_rows.extend(
        _run_kme_outage_scenarios(
            kem_backend=kem_backend, payload=payload, grade=grade, context=context
        )
    )

    for policy in (POLICY_FAIL_CLOSED, POLICY_GRACEFUL_FAILOVER):
        fault_rows.append(
            _run_link_down_scenario(
                policy,
                kem_backend=kem_backend,
                payload=payload,
                grade=grade,
                context=context,
            )
        )

    tamper_cases: list[dict[str, Any]] = []
    cfg = KMEConfig(
        key_rate_bps=0.0,
        initial_key_count=128,
        max_key_count=256,
        max_key_per_request=8,
    )
    kme = SimulatedKME(cfg)
    with running_server(kme, latency_sleep=False) as srv:
        pipeline = PQCE2EPipeline(
            KME014Client(srv.base_url, timeout=2.0), kem_backend=kem_backend
        )
        for size_index, mode in enumerate(MODES):
            case_payload = deterministic_payload(
                seed, f"tamper|{size_index}|{mode}", 1024
            )
            for case in _tamper_cases_for_mode(mode):
                tamper_cases.append(
                    _run_tamper_case(
                        pipeline,
                        mode,
                        case,
                        payload=case_payload,
                        grade=grade,
                        context=context,
                    )
                )

    fault_passed = sum(1 for row in fault_rows if row["pass"])
    tamper_passed = sum(1 for row in tamper_cases if row["pass"])
    return {
        "qkd_degradation": {
            "cases": fault_rows,
            "total": len(fault_rows),
            "passed": fault_passed,
            "failed": len(fault_rows) - fault_passed,
        },
        "tamper_fail_closed": {
            "cases": tamper_cases,
            "total": len(tamper_cases),
            "passed": tamper_passed,
            "failed": len(tamper_cases) - tamper_passed,
        },
        "summary": {
            "fault_total": len(fault_rows),
            "fault_passed": fault_passed,
            "tamper_total": len(tamper_cases),
            "tamper_passed": tamper_passed,
            "all_passed": fault_passed == len(fault_rows)
            and tamper_passed == len(tamper_cases),
        },
    }
