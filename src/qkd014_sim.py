"""ETSI GS QKD 014 v1.1.1 KME simulator + minimal stdlib client.

Scope (M0 scaffold for the ``open_qkd_pqc_e2e`` paper track)
------------------------------------------------------------
This module models the REST-based key delivery API of a Key Management Entity
(KME) between two Secure Application Entities (master SAE and slave SAE), as
specified in ETSI GS QKD 014 V1.1.1 (2019-02):

* ``GET  /api/v1/keys/{slave_SAE_ID}/status``   -> Status data format (§6.1)
* ``GET|POST /api/v1/keys/{slave_SAE_ID}/enc_keys`` -> Key container (§6.3)
* ``GET|POST /api/v1/keys/{master_SAE_ID}/dec_keys`` -> Key container (§6.3)

On top of the standard API, the simulator exposes a *non-standard* admin /
observability namespace (``/_sim/...``) used only by experiments:

* ``GET  /_sim/metrics``  -> simulated time, buffer level, counters
* ``POST /_sim/advance``  -> advance the deterministic simulated clock
* ``POST /_sim/fault``    -> inject link down / KME outage / key loss /
                             pool drop / rate change / clock advance

Simulated time model
--------------------
All internal timing (key generation, fault durations) uses a deterministic
*simulated clock* advanced by ``advance(dt)``.  Unit tests advance the clock
explicitly; the HTTP server CLI starts a background pump that advances the
simulated clock from real (monotonic) time, scaled by ``time_scale``.

The simulator is pure standard library (no third-party dependencies) so it
runs unchanged on the Windows 11 house PC (Python 3.13) and in CI/Linux.

Deliberate modeling limitations (state them in the paper)
---------------------------------------------------------
* No optical / physical layer: key generation is a parameterised bit rate
  (``key_rate_bps``), not a QKD device model.
* No authentication mechanism defined by ETSI GS QKD 014 beyond HTTP status
  401; an optional static bearer-token table is provided purely for tests.
* Keys live only in process memory; nothing is persisted or logged.  Key
  material is never written to metrics or logs.
* A single KME hosts both ends of one master/slave link; multi-hop trusted
  nodes and inter-KME relaying are out of scope for M0.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import logging
import math
import random
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator, Optional

logger = logging.getLogger(__name__)

MAX_REQUEST_BODY_BYTES = 1_048_576

# ---------------------------------------------------------------------------
# Errors (ETSI GS QKD 014 §6.5 Error data format: {"message": str, "details": [...]})
# ---------------------------------------------------------------------------


class ETSI014Error(Exception):
    """Base class for ETSI GS QKD 014 error responses."""

    status_code = 500
    default_message = "error on server side"

    def __init__(
        self,
        message: Optional[str] = None,
        details: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        self.message = message or self.default_message
        self.details = details
        super().__init__(self.message)

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


class BadRequestError(ETSI014Error):
    status_code = 400
    default_message = "bad request format"


class UnauthorizedError(ETSI014Error):
    status_code = 401
    default_message = "unauthorized"


class ServerUnavailableError(ETSI014Error):
    status_code = 503
    default_message = "error on server side"


class MethodNotAllowedError(ETSI014Error):
    status_code = 405
    default_message = "method not allowed"


# ---------------------------------------------------------------------------
# Configuration and state containers
# ---------------------------------------------------------------------------


@dataclass
class KMEConfig:
    """Static configuration of a simulated KME link."""

    source_kme_id: str = "KME-SIM-SRC-00000001"
    target_kme_id: str = "KME-SIM-TGT-00000002"
    master_sae_id: str = "MASTER-SAEA"
    slave_sae_id: str = "SLAVE-SAEB"
    key_size: int = 256  # bits; default key size delivered by the KME
    min_key_size: int = 64
    max_key_size: int = 1024
    max_key_count: int = 1024  # buffer capacity (number of keys)
    max_key_per_request: int = 128
    max_sae_id_count: int = 0  # 0 => key multicast (additional_slave_SAE_IDs) unsupported
    key_rate_bps: float = 4000.0  # secret-key generation rate in bits/second
    initial_key_count: int = 0  # pre-filled keys in the buffer at t=0
    latency_ms: float = 0.0  # optional per-request latency injection (HTTP layer only)
    jitter_ms: float = 0.0
    include_status_extension: bool = True
    # Optional static bearer tokens: token -> SAE ID (master or slave)
    auth_tokens: Optional[dict[str, str]] = None

    def validate(self) -> None:
        if not self.master_sae_id or not self.slave_sae_id:
            raise ValueError("master_sae_id and slave_sae_id must be non-empty")
        if self.master_sae_id == self.slave_sae_id:
            raise ValueError("master_sae_id and slave_sae_id must differ")
        for name in ("key_size", "min_key_size", "max_key_size", "max_key_count",
                     "max_key_per_request", "max_sae_id_count", "initial_key_count"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
        if self.key_size <= 0 or self.key_size % 8 != 0:
            raise ValueError("key_size must be a positive multiple of 8 bits")
        if self.min_key_size <= 0 or self.min_key_size % 8 != 0:
            raise ValueError("min_key_size must be a positive multiple of 8 bits")
        if self.max_key_size <= 0 or self.max_key_size % 8 != 0:
            raise ValueError("max_key_size must be a positive multiple of 8 bits")
        if not (self.min_key_size <= self.key_size <= self.max_key_size):
            raise ValueError("key_size must lie within [min_key_size, max_key_size]")
        if self.max_key_count < 1:
            raise ValueError("max_key_count must be >= 1")
        if self.max_key_per_request < 1:
            raise ValueError("max_key_per_request must be >= 1")
        if self.max_sae_id_count < 0:
            raise ValueError("max_sae_id_count must be >= 0")
        if not (0 <= self.initial_key_count <= self.max_key_count):
            raise ValueError("initial_key_count must lie within [0, max_key_count]")
        if isinstance(self.key_rate_bps, bool) or not isinstance(self.key_rate_bps, (int, float)):
            raise ValueError("key_rate_bps must be a number")
        if not math.isfinite(float(self.key_rate_bps)) or self.key_rate_bps < 0:
            raise ValueError("key_rate_bps must be finite and >= 0")
        for name in ("latency_ms", "jitter_ms"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number")
            if not math.isfinite(float(value)) or value < 0:
                raise ValueError(f"{name} must be finite and >= 0")
        if self.auth_tokens is not None:
            if not isinstance(self.auth_tokens, dict):
                raise ValueError("auth_tokens must be a dict of token -> SAE ID")
            allowed = {self.master_sae_id, self.slave_sae_id}
            for token, sae_id in self.auth_tokens.items():
                if not isinstance(token, str) or not token:
                    raise ValueError("auth token keys must be non-empty strings")
                if sae_id not in allowed:
                    raise ValueError("auth_tokens values must be master_sae_id or slave_sae_id")


@dataclass
class IssuedKey:
    """A key delivered by enc_keys and awaiting (or past) dec_keys."""

    key_id: str
    key: bytes
    size_bits: int
    created_at: float
    retrieved: bool = False
    lost: bool = False
    retrieved_at: Optional[float] = None
    allowed_slave_ids: tuple[str, ...] = ()


@dataclass
class Metrics:
    """Counters for availability / degradation analysis."""

    keys_generated: int = 0
    keys_issued: int = 0
    keys_retrieved: int = 0
    enc_requests: int = 0
    enc_success: int = 0
    enc_error_400: int = 0
    enc_error_401: int = 0
    enc_error_503_insufficient: int = 0
    enc_error_503_outage: int = 0
    dec_requests: int = 0
    dec_success: int = 0
    dec_error_400: int = 0
    dec_error_401: int = 0
    dec_error_503: int = 0
    status_requests: int = 0
    status_503: int = 0
    depletion_first_at: Optional[float] = None
    depletion_last_at: Optional[float] = None
    link_down_episodes: int = 0
    link_down_seconds: float = 0.0
    outage_episodes: int = 0
    outage_seconds: float = 0.0


# ---------------------------------------------------------------------------
# Core simulator (deterministic simulated clock, thread-safe)
# ---------------------------------------------------------------------------


class SimulatedKME:
    """In-process model of an ETSI GS QKD 014 KME link.

    All public methods are thread-safe (a re-entrant lock guards state).
    Time is measured in *simulated seconds* starting at 0.0.  Call
    :meth:`advance` to move time forward (or let the HTTP server's refill
    pump do it from real time).
    """

    def __init__(self, config: Optional[KMEConfig] = None) -> None:
        self.config = config or KMEConfig()
        self.config.validate()
        self._lock = threading.RLock()
        self._now: float = 0.0
        self._credit_bits: float = 0.0
        self._key_rate_bps: float = float(self.config.key_rate_bps)
        self._pool: deque[bytes] = deque()
        self._issued: dict[str, IssuedKey] = {}
        self._metrics = Metrics()
        self._jitter_rng = random.Random(20261221)

        # Fault state (simulated time)
        self._link_down: bool = False
        self._link_down_started: Optional[float] = None
        self._link_down_until: Optional[float] = None
        self._outage: bool = False
        self._outage_started: Optional[float] = None
        self._outage_until: Optional[float] = None

        if self.config.initial_key_count > 0:
            for _ in range(self.config.initial_key_count):
                self._pool.append(self._new_key_bytes(self.config.key_size))
            self._metrics.keys_generated += self.config.initial_key_count

    # -- time / key generation ------------------------------------------------

    @property
    def now(self) -> float:
        with self._lock:
            return self._now

    def _new_key_bytes(self, size_bits: Optional[int] = None) -> bytes:
        bits = self.config.key_size if size_bits is None else size_bits
        return secrets.token_bytes(bits // 8)

    def _expire_faults_locked(self) -> None:
        if (
            self._link_down
            and self._link_down_until is not None
            and self._now >= self._link_down_until
        ):
            self._close_link_down_locked(self._now)
        if (
            self._outage
            and self._outage_until is not None
            and self._now >= self._outage_until
        ):
            self._close_outage_locked(self._now)

    def _generate_from_credit_locked(self) -> int:
        cfg = self.config
        if self._key_rate_bps <= 0:
            return 0
        n_total = int(self._credit_bits // cfg.key_size)
        if n_total <= 0:
            return 0
        available = cfg.max_key_count - len(self._pool)
        n_add = min(n_total, max(0, available))
        for _ in range(n_add):
            self._pool.append(self._new_key_bytes(cfg.key_size))
        # Keep only the fractional remainder (< 1 key) when the buffer fills.
        self._credit_bits -= n_total * cfg.key_size
        if self._credit_bits < 0:  # numerical guard
            self._credit_bits = 0.0
        self._metrics.keys_generated += n_add
        return n_add

    def advance(self, dt: float) -> int:
        """Advance the simulated clock by ``dt`` seconds; return keys generated."""
        if isinstance(dt, bool) or not isinstance(dt, (int, float)) or not math.isfinite(float(dt)):
            raise ValueError("dt must be a finite number")
        if dt < 0:
            raise ValueError("dt must be >= 0")
        dt = float(dt)
        with self._lock:
            if dt == 0:
                self._expire_faults_locked()
                return 0
            remaining = dt
            generated = 0
            while remaining > 0:
                self._expire_faults_locked()
                next_events = [
                    t for t in (self._link_down_until, self._outage_until)
                    if t is not None
                ]
                until_next = (min(next_events) - self._now) if next_events else remaining
                if until_next <= 0:
                    until_next = remaining
                step = min(remaining, until_next)
                self._now += step
                remaining -= step
                if not self._link_down and not self._outage:
                    self._credit_bits += self._key_rate_bps * step
                    generated += self._generate_from_credit_locked()
            self._expire_faults_locked()
            return generated

    # -- fault injection ------------------------------------------------------

    def _close_link_down_locked(self, at: float) -> None:
        if self._link_down_started is not None:
            self._metrics.link_down_seconds += max(0.0, at - self._link_down_started)
        self._link_down = False
        self._link_down_started = None
        self._link_down_until = None

    def _close_outage_locked(self, at: float) -> None:
        if self._outage_started is not None:
            self._metrics.outage_seconds += max(0.0, at - self._outage_started)
        self._outage = False
        self._outage_started = None
        self._outage_until = None

    def set_link_down(self, down: bool = True, duration_s: Optional[float] = None) -> dict[str, Any]:
        """Pause key generation (QKD link down).  Stored keys remain deliverable."""
        if not isinstance(down, bool):
            raise BadRequestError("link_down must be a boolean")
        if duration_s is not None:
            if isinstance(duration_s, bool) or not isinstance(duration_s, (int, float)):
                raise BadRequestError("duration_s must be a number or null")
            if not math.isfinite(float(duration_s)) or duration_s < 0:
                raise BadRequestError("duration_s must be finite and >= 0")
        with self._lock:
            if down:
                if duration_s is not None and duration_s <= 0:
                    return self.state()
                if not self._link_down:
                    self._link_down = True
                    self._link_down_started = self._now
                    self._metrics.link_down_episodes += 1
                self._link_down_until = None if duration_s is None else self._now + float(duration_s)
            elif self._link_down:
                self._close_link_down_locked(self._now)
        return self.state()

    def set_kme_outage(self, outage: bool = True, duration_s: Optional[float] = None) -> dict[str, Any]:
        """Simulate a KME service outage: API returns 503 and generation pauses."""
        if not isinstance(outage, bool):
            raise BadRequestError("kme_outage must be a boolean")
        if duration_s is not None:
            if isinstance(duration_s, bool) or not isinstance(duration_s, (int, float)):
                raise BadRequestError("duration_s must be a number or null")
            if not math.isfinite(float(duration_s)) or duration_s < 0:
                raise BadRequestError("duration_s must be finite and >= 0")
        with self._lock:
            if outage:
                if duration_s is not None and duration_s <= 0:
                    return self.state()
                if not self._outage:
                    self._outage = True
                    self._outage_started = self._now
                    self._metrics.outage_episodes += 1
                self._outage_until = None if duration_s is None else self._now + float(duration_s)
            elif self._outage:
                self._close_outage_locked(self._now)
        return self.state()

    def set_key_rate_bps(self, key_rate_bps: float) -> dict[str, Any]:
        if isinstance(key_rate_bps, bool) or not isinstance(key_rate_bps, (int, float)):
            raise BadRequestError("key_rate_bps must be a number")
        if not math.isfinite(float(key_rate_bps)) or key_rate_bps < 0:
            raise BadRequestError("key_rate_bps must be finite and >= 0")
        with self._lock:
            self._key_rate_bps = float(key_rate_bps)
            return self.state()

    def drop_pool(self, fraction: float = 1.0) -> int:
        """Drop a fraction (0..1) of buffered (unissued) keys; return dropped count."""
        if isinstance(fraction, bool) or not isinstance(fraction, (int, float)):
            raise BadRequestError("drop_pool_fraction must be a number")
        if not (0.0 <= float(fraction) <= 1.0):
            raise BadRequestError("drop_pool_fraction must be between 0 and 1")
        with self._lock:
            total = len(self._pool)
            n_drop = int(round(total * float(fraction)))
            if n_drop <= 0:
                return 0
            for _ in range(n_drop):
                self._pool.pop()  # newest keys dropped first (deterministic)
            return n_drop

    def exhaust(self) -> int:
        """Empty the buffered key pool and fractional credit; return keys removed."""
        with self._lock:
            n = len(self._pool)
            self._pool.clear()
            self._credit_bits = 0.0
            return n

    def inject_key_loss(
        self,
        key_ids: Optional[list[str]] = None,
        fraction: float = 1.0,
    ) -> list[str]:
        """Mark issued-but-unretrieved keys as lost (dec_keys will answer 400).

        Without ``key_ids``, a deterministic fraction of outstanding keys is
        lost (oldest-issued first), modelling post-distribution key mismatch.
        """
        with self._lock:
            if key_ids is not None:
                if not isinstance(key_ids, list) or any(not isinstance(k, str) for k in key_ids):
                    raise BadRequestError("key_ids must be an array of strings")
                lost: list[str] = []
                for kid in key_ids:
                    rec = self._issued.get(kid)
                    if rec is not None and not rec.retrieved and not rec.lost:
                        rec.lost = True
                        lost.append(kid)
                return lost
            if isinstance(fraction, bool) or not isinstance(fraction, (int, float)):
                raise BadRequestError("lose_issued_fraction must be a number")
            if not (0.0 <= float(fraction) <= 1.0):
                raise BadRequestError("lose_issued_fraction must be between 0 and 1")
            outstanding = [
                kid for kid, rec in self._issued.items()
                if not rec.retrieved and not rec.lost
            ]
            n_lost = int(round(len(outstanding) * float(fraction)))
            lost_ids = outstanding[:n_lost]
            for kid in lost_ids:
                self._issued[kid].lost = True
            return lost_ids

    # -- ETSI GS QKD 014 core operations -------------------------------------

    def _validate_key_request(
        self,
        number: Any,
        size: Any,
        additional_slave_sae_ids: Any,
        extension_mandatory: Any,
    ) -> tuple[int, int, tuple[str, ...]]:
        cfg = self.config
        if isinstance(number, bool) or not isinstance(number, int):
            raise BadRequestError("number must be an integer")
        if number < 1 or number > cfg.max_key_per_request:
            raise BadRequestError(f"number must be between 1 and {cfg.max_key_per_request}")
        if size is None:
            size = cfg.key_size
        if isinstance(size, bool) or not isinstance(size, int):
            raise BadRequestError("size must be an integer")
        if size % 8 != 0:
            raise BadRequestError("size must be a multiple of 8 bits")
        if size < cfg.min_key_size or size > cfg.max_key_size:
            raise BadRequestError(
                f"size must be between {cfg.min_key_size} and {cfg.max_key_size} bits"
            )
        if size != cfg.key_size:
            raise BadRequestError(
                f"simulator pool only supports size={cfg.key_size} bits"
            )
        allowed: list[str] = [cfg.slave_sae_id]
        if additional_slave_sae_ids is not None:
            if not isinstance(additional_slave_sae_ids, list) or any(
                not isinstance(x, str) or not x for x in additional_slave_sae_ids
            ):
                raise BadRequestError(
                    "additional_slave_SAE_IDs must be an array of non-empty strings"
                )
            if len(additional_slave_sae_ids) > cfg.max_sae_id_count:
                raise BadRequestError(
                    "too many additional_slave_SAE_IDs "
                    f"(max_SAE_ID_count={cfg.max_sae_id_count})"
                )
            allowed.extend(additional_slave_sae_ids)
        if extension_mandatory:
            if not isinstance(extension_mandatory, list):
                raise BadRequestError("extension_mandatory must be an array")
            raise BadRequestError("not all extension_mandatory parameters are supported")
        return number, size, tuple(dict.fromkeys(allowed))

    def enc_keys(
        self,
        slave_sae_id: str,
        *,
        number: int = 1,
        size: Optional[int] = None,
        additional_slave_sae_ids: Optional[list[str]] = None,
        extension_mandatory: Optional[list[Any]] = None,
        extension_optional: Optional[list[Any]] = None,  # accepted and ignored per spec
    ) -> dict[str, Any]:
        """ETSI GS QKD 014 §5.3 Get key (called by the master SAE's KME)."""
        del extension_optional
        with self._lock:
            self._metrics.enc_requests += 1
            try:
                cfg = self.config
                if slave_sae_id != cfg.slave_sae_id:
                    self._metrics.enc_error_401 += 1
                    raise UnauthorizedError(f"unknown slave_SAE_ID: {slave_sae_id}")
                if self._outage:
                    self._metrics.enc_error_503_outage += 1
                    raise ServerUnavailableError("KME temporarily unavailable (simulated outage)")
                number, size, allowed_slaves = self._validate_key_request(
                    number, size, additional_slave_sae_ids, extension_mandatory
                )
                available = len(self._pool)
                if available < number:
                    self._metrics.enc_error_503_insufficient += 1
                    if self._metrics.depletion_first_at is None:
                        self._metrics.depletion_first_at = self._now
                    self._metrics.depletion_last_at = self._now
                    raise ServerUnavailableError(
                        f"insufficient keys in KME pool: requested {number}, available {available}"
                    )
                containers: list[dict[str, str]] = []
                for _ in range(number):
                    raw = self._pool.popleft()
                    kid = str(uuid.uuid4())
                    self._issued[kid] = IssuedKey(
                        key_id=kid,
                        key=raw,
                        size_bits=size,
                        created_at=self._now,
                        allowed_slave_ids=allowed_slaves,
                    )
                    containers.append(
                        {"key_ID": kid, "key": base64.b64encode(raw).decode("ascii")}
                    )
                self._metrics.keys_issued += number
                self._metrics.enc_success += 1
                return {"keys": containers}
            except BadRequestError:
                self._metrics.enc_error_400 += 1
                raise

    def dec_keys(self, master_sae_id: str, key_ids: list[str]) -> dict[str, Any]:
        """ETSI GS QKD 014 §5.4 Get key with key IDs (called by the slave SAE's KME)."""
        with self._lock:
            self._metrics.dec_requests += 1
            try:
                cfg = self.config
                if master_sae_id != cfg.master_sae_id:
                    self._metrics.dec_error_401 += 1
                    raise UnauthorizedError(f"unknown master_SAE_ID: {master_sae_id}")
                if self._outage:
                    self._metrics.dec_error_503 += 1
                    raise ServerUnavailableError("KME temporarily unavailable (simulated outage)")
                if (
                    not isinstance(key_ids, list)
                    or not key_ids
                    or any(not isinstance(k, str) or not k for k in key_ids)
                ):
                    raise BadRequestError("key_IDs must be a non-empty array of key ID strings")
                missing = [
                    kid for kid in key_ids
                    if kid not in self._issued
                    or self._issued[kid].retrieved
                    or self._issued[kid].lost
                ]
                if missing:
                    raise BadRequestError(
                        "one or more keys specified are not found on KME",
                        details=[{"missing_key_IDs": missing}],
                    )
                containers: list[dict[str, str]] = []
                for kid in key_ids:
                    rec = self._issued[kid]
                    rec.retrieved = True
                    rec.retrieved_at = self._now
                    containers.append(
                        {"key_ID": kid, "key": base64.b64encode(rec.key).decode("ascii")}
                    )
                self._metrics.keys_retrieved += len(key_ids)
                self._metrics.dec_success += 1
                return {"keys": containers}
            except BadRequestError:
                self._metrics.dec_error_400 += 1
                raise

    def status(self, slave_sae_id: str) -> dict[str, Any]:
        """ETSI GS QKD 014 §5.2 Get status (§6.1 Status data format)."""
        with self._lock:
            self._metrics.status_requests += 1
            cfg = self.config
            if slave_sae_id != cfg.slave_sae_id:
                raise UnauthorizedError(f"unknown slave_SAE_ID: {slave_sae_id}")
            if self._outage:
                self._metrics.status_503 += 1
                raise ServerUnavailableError("KME temporarily unavailable (simulated outage)")
            body: dict[str, Any] = {
                "source_KME_ID": cfg.source_kme_id,
                "target_KME_ID": cfg.target_kme_id,
                "master_SAE_ID": cfg.master_sae_id,
                "slave_SAE_ID": cfg.slave_sae_id,
                "key_size": cfg.key_size,
                "stored_key_count": len(self._pool),
                "max_key_count": cfg.max_key_count,
                "max_key_per_request": cfg.max_key_per_request,
                "max_key_size": cfg.max_key_size,
                "min_key_size": cfg.min_key_size,
                "max_SAE_ID_count": cfg.max_sae_id_count,
            }
            if cfg.include_status_extension:
                outstanding = sum(
                    1 for rec in self._issued.values()
                    if not rec.retrieved and not rec.lost
                )
                body["status_extension"] = {
                    "simulator": {
                        "sim_time_s": round(self._now, 6),
                        "link_up": not self._link_down,
                        "kme_available": not self._outage,
                        "degraded": self._link_down or self._outage,
                        "key_rate_bps": self._key_rate_bps,
                        "credit_bits": round(self._credit_bits, 6),
                        "issued_unretrieved": outstanding,
                        "pool_fill_ratio": (
                            round(len(self._pool) / cfg.max_key_count, 6)
                            if cfg.max_key_count else 0.0
                        ),
                    }
                }
            return body

    # -- observability --------------------------------------------------------

    def sample_jitter_ms(self) -> float:
        with self._lock:
            if self.config.jitter_ms <= 0:
                return 0.0
            return self._jitter_rng.uniform(0.0, self.config.jitter_ms)

    def state(self) -> dict[str, Any]:
        """Return a JSON-serialisable snapshot of simulator state and counters."""
        with self._lock:
            m = self._metrics
            link_down_total = m.link_down_seconds + (
                max(0.0, self._now - self._link_down_started)
                if self._link_down and self._link_down_started is not None else 0.0
            )
            outage_total = m.outage_seconds + (
                max(0.0, self._now - self._outage_started)
                if self._outage and self._outage_started is not None else 0.0
            )
            outstanding = sum(
                1 for rec in self._issued.values()
                if not rec.retrieved and not rec.lost
            )
            return {
                "sim_time_s": round(self._now, 6),
                "link_up": not self._link_down,
                "kme_available": not self._outage,
                "degraded": self._link_down or self._outage,
                "key_rate_bps": self._key_rate_bps,
                "key_size": self.config.key_size,
                "stored_key_count": len(self._pool),
                "max_key_count": self.config.max_key_count,
                "credit_bits": round(self._credit_bits, 6),
                "issued_unretrieved": outstanding,
                "metrics": {
                    "keys_generated": m.keys_generated,
                    "keys_issued": m.keys_issued,
                    "keys_retrieved": m.keys_retrieved,
                    "enc_requests": m.enc_requests,
                    "enc_success": m.enc_success,
                    "enc_error_400": m.enc_error_400,
                    "enc_error_401": m.enc_error_401,
                    "enc_error_503_insufficient": m.enc_error_503_insufficient,
                    "enc_error_503_outage": m.enc_error_503_outage,
                    "dec_requests": m.dec_requests,
                    "dec_success": m.dec_success,
                    "dec_error_400": m.dec_error_400,
                    "dec_error_401": m.dec_error_401,
                    "dec_error_503": m.dec_error_503,
                    "status_requests": m.status_requests,
                    "status_503": m.status_503,
                    "depletion_first_at": m.depletion_first_at,
                    "depletion_last_at": m.depletion_last_at,
                    "link_down_episodes": m.link_down_episodes,
                    "link_down_seconds": round(link_down_total, 6),
                    "outage_episodes": m.outage_episodes,
                    "outage_seconds": round(outage_total, 6),
                    "enc_availability": (
                        m.enc_success / m.enc_requests if m.enc_requests else None
                    ),
                },
            }


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

_ROUTE_STATUS = re.compile(r"^/api/v1/keys/([^/]+)/status$")
_ROUTE_ENC = re.compile(r"^/api/v1/keys/([^/]+)/enc_keys$")
_ROUTE_DEC = re.compile(r"^/api/v1/keys/([^/]+)/dec_keys$")


class KMEHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server exposing a :class:`SimulatedKME`."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        kme: SimulatedKME,
        *,
        latency_sleep: bool = True,
    ) -> None:
        self.kme = kme
        self.latency_sleep = latency_sleep
        self._pump_stop = threading.Event()
        self._pump_thread: Optional[threading.Thread] = None
        super().__init__(server_address, KMEHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[0], self.server_address[1]
        if ":" in str(host):
            host = f"[{host}]"
        return f"http://{host}:{port}"

    def start_refill_pump(self, interval_s: float = 0.05, time_scale: float = 1.0) -> None:
        """Advance simulated time from real monotonic time in a background thread."""
        if self._pump_thread is not None and self._pump_thread.is_alive():
            return
        if interval_s <= 0 or time_scale <= 0:
            raise ValueError("interval_s and time_scale must be > 0")
        self._pump_stop.clear()

        def _loop() -> None:
            last = time.monotonic()
            while not self._pump_stop.wait(interval_s):
                now = time.monotonic()
                dt = (now - last) * time_scale
                last = now
                if dt > 0:
                    self.kme.advance(dt)

        self._pump_thread = threading.Thread(
            target=_loop, name="kme-sim-refill-pump", daemon=True
        )
        self._pump_thread.start()

    def stop_refill_pump(self) -> None:
        self._pump_stop.set()
        thread = self._pump_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._pump_thread = None

    def server_close(self) -> None:
        try:
            self.stop_refill_pump()
        finally:
            super().server_close()


class KMEHandler(BaseHTTPRequestHandler):
    """Request handler implementing ETSI GS QKD 014 v1.1.1 + /_sim admin routes."""

    server_version = "QKD014-KME-Sim/0.1"
    server: KMEHTTPServer  # type: ignore[assignment]

    # Keep test output quiet; fuse logging can be enabled by the caller.
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        logger.debug("%s - %s", self.address_string(), fmt % args)

    # -- low-level helpers ----------------------------------------------------

    def _send_json(self, status_code: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _send_etsi_error(self, err: ETSI014Error) -> None:
        self._send_json(err.status_code, err.to_payload())

    def _read_json_body(self, *, optional: bool) -> dict[str, Any]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raw = b""
        else:
            try:
                length = int(raw_length)
            except ValueError:
                raise BadRequestError("invalid Content-Length header")
            if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                raise BadRequestError("request body size is out of range")
            raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            if optional:
                return {}
            raise BadRequestError("request body is required")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BadRequestError("invalid JSON body")
        if not isinstance(data, dict):
            raise BadRequestError("JSON body must be an object")
        return data

    def _apply_sim_latency(self) -> None:
        if not self.server.latency_sleep:
            return
        cfg = self.server.kme.config
        total_ms = cfg.latency_ms + self.server.kme.sample_jitter_ms()
        if total_ms > 0:
            time.sleep(total_ms / 1000.0)

    def _authorize(self, role: str) -> None:
        """Optional static bearer-token authorization (sim-only; not in ETSI 014)."""
        tokens = self.server.kme.config.auth_tokens
        if tokens is None:
            return
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            raise UnauthorizedError("missing bearer token")
        token = header[len("Bearer "):].strip()
        sae_id = tokens.get(token)
        if sae_id is None:
            raise UnauthorizedError("invalid bearer token")
        cfg = self.server.kme.config
        if role == "master" and sae_id != cfg.master_sae_id:
            raise UnauthorizedError("token is not authorized for the master SAE role")
        if role == "slave" and sae_id != cfg.slave_sae_id:
            raise UnauthorizedError("token is not authorized for the slave SAE role")

    @staticmethod
    def _query_int(query: dict[str, list[str]], name: str) -> Optional[int]:
        values = query.get(name)
        if not values:
            return None
        raw = values[0]
        try:
            return int(raw)
        except (TypeError, ValueError):
            raise BadRequestError(f"query parameter {name} must be an integer")

    # -- dispatch -------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        try:
            # ---- simulator admin/observability namespace (non-standard) ----
            if path == "/_sim/metrics":
                if method != "GET":
                    raise MethodNotAllowedError("use GET for /_sim/metrics")
                self._send_json(200, self.server.kme.state())
                return
            if path == "/_sim/advance":
                if method != "POST":
                    raise MethodNotAllowedError("use POST for /_sim/advance")
                body = self._read_json_body(optional=False)
                if "seconds" not in body:
                    raise BadRequestError("'seconds' is required")
                seconds = body["seconds"]
                if (
                    isinstance(seconds, bool)
                    or not isinstance(seconds, (int, float))
                    or not math.isfinite(float(seconds))
                    or seconds < 0
                ):
                    raise BadRequestError("seconds must be a finite number >= 0")
                generated = self.server.kme.advance(float(seconds))
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "generated": generated,
                        "state": self.server.kme.state(),
                    },
                )
                return
            if path == "/_sim/fault":
                if method != "POST":
                    raise MethodNotAllowedError("use POST for /_sim/fault")
                self._handle_sim_fault(self._read_json_body(optional=False))
                return

            # ---- ETSI GS QKD 014 namespace ----
            match = _ROUTE_STATUS.fullmatch(path)
            if match:
                if method != "GET":
                    raise MethodNotAllowedError("use GET for /status")
                sae_id = urllib.parse.unquote(match.group(1))
                self._apply_sim_latency()
                self._authorize("any")
                body = self.server.kme.status(sae_id)
                self._send_json(200, body)
                return

            match = _ROUTE_ENC.fullmatch(path)
            if match:
                if method not in ("GET", "POST"):
                    raise MethodNotAllowedError("use GET or POST for /enc_keys")
                slave_sae_id = urllib.parse.unquote(match.group(1))
                self._apply_sim_latency()
                self._authorize("master")
                if method == "GET":
                    req: dict[str, Any] = {}
                    number = self._query_int(query, "number")
                    size = self._query_int(query, "size")
                    if number is not None:
                        req["number"] = number
                    if size is not None:
                        req["size"] = size
                else:
                    req = self._read_json_body(optional=True)
                body = self.server.kme.enc_keys(
                    slave_sae_id,
                    number=req.get("number", 1),
                    size=req.get("size"),
                    additional_slave_sae_ids=req.get("additional_slave_SAE_IDs"),
                    extension_mandatory=req.get("extension_mandatory"),
                    extension_optional=req.get("extension_optional"),
                )
                self._send_json(200, body)
                return

            match = _ROUTE_DEC.fullmatch(path)
            if match:
                if method not in ("GET", "POST"):
                    raise MethodNotAllowedError("use GET or POST for /dec_keys")
                master_sae_id = urllib.parse.unquote(match.group(1))
                self._apply_sim_latency()
                self._authorize("slave")
                if method == "GET":
                    key_ids = query.get("key_ID", [])
                    if not key_ids:
                        raise BadRequestError("query parameter key_ID is required")
                else:
                    req = self._read_json_body(optional=False)
                    raw_items = req.get("key_IDs")
                    if not isinstance(raw_items, list) or not raw_items:
                        raise BadRequestError("key_IDs must be a non-empty array")
                    key_ids = []
                    for item in raw_items:
                        if isinstance(item, dict) and isinstance(item.get("key_ID"), str):
                            key_ids.append(item["key_ID"])
                        else:
                            raise BadRequestError(
                                "each entry of key_IDs must be an object with string key_ID"
                            )
                body = self.server.kme.dec_keys(master_sae_id, key_ids)
                self._send_json(200, body)
                return

            self._send_json(404, {"message": "not found"})
        except ETSI014Error as err:
            self._send_etsi_error(err)
        except Exception:  # pragma: no cover - defensive guard
            logger.exception("unhandled simulator error for %s %s", method, path)
            self._send_json(500, {"message": "internal simulator error"})

    def _handle_sim_fault(self, body: dict[str, Any]) -> None:
        kme = self.server.kme
        actions: dict[str, Any] = {}
        used = False

        if "advance_s" in body:
            seconds = body["advance_s"]
            if (
                isinstance(seconds, bool)
                or not isinstance(seconds, (int, float))
                or not math.isfinite(float(seconds))
                or seconds < 0
            ):
                raise BadRequestError("advance_s must be a finite number >= 0")
            generated = kme.advance(float(seconds))
            actions["advance_s"] = {"seconds": float(seconds), "generated": generated}
            used = True

        if "key_rate_bps" in body:
            kme.set_key_rate_bps(body["key_rate_bps"])
            actions["key_rate_bps"] = kme.state()["key_rate_bps"]
            used = True

        if "link_down" in body:
            down = body["link_down"]
            duration = body.get("link_down_duration_s", body.get("duration_s"))
            state = kme.set_link_down(down, duration_s=duration if down else None)
            actions["link_down"] = {"link_down": down, "link_up": state["link_up"]}
            used = True

        if "outage" in body or "kme_outage" in body:
            outage = body.get("outage", body.get("kme_outage"))
            duration = body.get("outage_duration_s", body.get("duration_s"))
            state = kme.set_kme_outage(outage, duration_s=duration if outage else None)
            actions["outage"] = {"kme_available": state["kme_available"]}
            used = True

        if "drop_pool_fraction" in body:
            dropped = kme.drop_pool(body["drop_pool_fraction"])
            actions["drop_pool_fraction"] = {"dropped": dropped}
            used = True

        if "exhaust" in body:
            if not isinstance(body["exhaust"], bool):
                raise BadRequestError("exhaust must be a boolean")
            if body["exhaust"]:
                dropped = kme.exhaust()
                actions["exhaust"] = {"dropped": dropped}
            used = True

        if "key_ids" in body:
            lost = kme.inject_key_loss(key_ids=body["key_ids"])
            actions["key_ids"] = {"lost_key_IDs": lost}
            used = True
        elif "lose_issued_fraction" in body:
            lost = kme.inject_key_loss(fraction=body["lose_issued_fraction"])
            actions["lose_issued_fraction"] = {"lost_key_IDs": lost}
            used = True

        if not used:
            raise BadRequestError("no simulator action provided")
        self._send_json(200, {"ok": True, "actions": actions, "state": kme.state()})


@contextlib.contextmanager
def running_server(
    kme: Optional[SimulatedKME] = None,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    auto_advance: bool = False,
    tick_s: float = 0.05,
    time_scale: float = 1.0,
    latency_sleep: bool = True,
) -> Iterator[KMEHTTPServer]:
    """Run a KME HTTP server in a background thread for tests or experiments."""
    kme = kme or SimulatedKME()
    server = KMEHTTPServer((host, port), kme, latency_sleep=latency_sleep)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.02},
        name="kme-sim-http",
        daemon=True,
    )
    thread.start()
    if auto_advance:
        server.start_refill_pump(interval_s=tick_s, time_scale=time_scale)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# Minimal stdlib client (handy for tests and later broker prototypes)
# ---------------------------------------------------------------------------


class KME014ClientError(Exception):
    """HTTP error returned by the KME simulator."""

    def __init__(self, status: int, payload: Any) -> None:
        self.status = status
        self.payload = payload
        message = payload.get("message") if isinstance(payload, dict) else str(payload)
        super().__init__(f"HTTP {status}: {message}")


class KME014Client:
    """Tiny ETSI GS QKD 014 HTTP client using :mod:`urllib` only."""

    def __init__(
        self,
        base_url: str,
        *,
        master_sae_id: str = "MASTER-SAEA",
        slave_sae_id: str = "SLAVE-SAEB",
        auth_token: Optional[str] = None,
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.master_sae_id = master_sae_id
        self.slave_sae_id = slave_sae_id
        self.auth_token = auth_token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: Optional[dict[str, Any]] = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                return json.loads(raw.decode("utf-8")) if raw else None
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                parsed: Any = json.loads(raw.decode("utf-8"))
            except Exception:  # noqa: BLE001 - non-JSON error body fallback
                parsed = {"message": raw.decode("utf-8", "replace")}
            raise KME014ClientError(err.code, parsed) from None

    def _sae(self, sae_id: str) -> str:
        return urllib.parse.quote(sae_id, safe="")

    def status(self) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/keys/{self._sae(self.slave_sae_id)}/status")

    def enc_keys(
        self,
        number: int = 1,
        size: Optional[int] = None,
        *,
        additional_slave_sae_ids: Optional[list[str]] = None,
        extra_fields: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"number": number}
        if size is not None:
            payload["size"] = size
        if additional_slave_sae_ids is not None:
            payload["additional_slave_SAE_IDs"] = additional_slave_sae_ids
        if extra_fields:
            payload.update(extra_fields)
        return self._request(
            "POST", f"/api/v1/keys/{self._sae(self.slave_sae_id)}/enc_keys", payload
        )

    def enc_keys_get(self, number: Optional[int] = None, size: Optional[int] = None) -> dict[str, Any]:
        params: dict[str, str] = {}
        if number is not None:
            params["number"] = str(number)
        if size is not None:
            params["size"] = str(size)
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        return self._request(
            "GET", f"/api/v1/keys/{self._sae(self.slave_sae_id)}/enc_keys{query}"
        )

    def dec_keys(self, key_ids: list[str]) -> dict[str, Any]:
        payload = {"key_IDs": [{"key_ID": kid} for kid in key_ids]}
        return self._request(
            "POST", f"/api/v1/keys/{self._sae(self.master_sae_id)}/dec_keys", payload
        )

    def dec_keys_get(self, key_id: str) -> dict[str, Any]:
        query = urllib.parse.urlencode({"key_ID": key_id})
        return self._request(
            "GET", f"/api/v1/keys/{self._sae(self.master_sae_id)}/dec_keys?{query}"
        )

    def metrics(self) -> dict[str, Any]:
        return self._request("GET", "/_sim/metrics")

    def fault(self, **actions: Any) -> dict[str, Any]:
        return self._request("POST", "/_sim/fault", actions)

    def advance(self, seconds: float) -> dict[str, Any]:
        return self._request("POST", "/_sim/advance", {"seconds": seconds})


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parse_auth_tokens(values: Optional[list[str]]) -> Optional[dict[str, str]]:
    if not values:
        return None
    tokens: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise SystemExit(f"invalid --auth-token {item!r}; expected TOKEN=SAE_ID")
        token, sae_id = item.split("=", 1)
        if not token or not sae_id:
            raise SystemExit(f"invalid --auth-token {item!r}; expected TOKEN=SAE_ID")
        tokens[token] = sae_id
    return tokens


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "ETSI GS QKD 014 v1.1.1 KME simulator (deterministic key pool, "
            "fault injection, /_sim observability)"
        )
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8541)
    parser.add_argument("--master-sae-id", default="MASTER-SAEA")
    parser.add_argument("--slave-sae-id", default="SLAVE-SAEB")
    parser.add_argument("--key-rate-bps", type=float, default=4000.0,
                        help="secret-key generation rate in bits/second")
    parser.add_argument("--key-size", type=int, default=256, help="key size in bits")
    parser.add_argument("--max-keys", type=int, default=1024, help="key buffer capacity")
    parser.add_argument("--initial-keys", type=int, default=64)
    parser.add_argument("--max-key-per-request", type=int, default=128)
    parser.add_argument("--max-sae-id-count", type=int, default=0)
    parser.add_argument("--latency-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--no-status-extension", action="store_true")
    parser.add_argument("--auth-token", action="append", default=None,
                        metavar="TOKEN=SAE_ID", help="enable static bearer tokens (repeatable)")
    parser.add_argument("--time-scale", type=float, default=1.0,
                        help="simulated seconds per real second for the refill pump")
    parser.add_argument("--verbose", action="store_true")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = KMEConfig(
        master_sae_id=args.master_sae_id,
        slave_sae_id=args.slave_sae_id,
        key_size=args.key_size,
        max_key_count=args.max_keys,
        max_key_per_request=args.max_key_per_request,
        max_sae_id_count=args.max_sae_id_count,
        key_rate_bps=args.key_rate_bps,
        initial_key_count=args.initial_keys,
        latency_ms=args.latency_ms,
        jitter_ms=args.jitter_ms,
        include_status_extension=not args.no_status_extension,
        auth_tokens=_parse_auth_tokens(args.auth_token),
    )
    kme = SimulatedKME(config)
    server = KMEHTTPServer((args.host, args.port), kme)
    server.start_refill_pump(interval_s=0.05, time_scale=args.time_scale)
    base = server.base_url
    print(f"ETSI GS QKD 014 KME simulator listening on {base}")
    print(f"  master_SAE_ID={config.master_sae_id}  slave_SAE_ID={config.slave_sae_id}")
    print(f"  key_size={config.key_size} bit, key_rate={config.key_rate_bps} bit/s, "
          f"buffer={config.initial_key_count}/{config.max_key_count}")
    print(f"  status:   GET  {base}/api/v1/keys/{config.slave_sae_id}/status")
    print(f"  enc_keys: POST {base}/api/v1/keys/{config.slave_sae_id}/enc_keys  body {{\"number\":1}}")
    print(f"  dec_keys: POST {base}/api/v1/keys/{config.master_sae_id}/dec_keys  "
          f"body {{\"key_IDs\":[{{\"key_ID\":\"...\"}}]}}")
    print(f"  metrics:  GET  {base}/_sim/metrics")
    print(f"  fault:    POST {base}/_sim/fault  e.g. {{\"advance_s\":10,\"link_down\":true,\"duration_s\":30}}")
    sys.stdout.flush()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
