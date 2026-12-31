#!/usr/bin/env python3
"""M1 benchmark CLI for open_qkd_pqc_e2e.

Runs the simulated ETSI GS QKD 014 hybrid transport -> storage envelope
benchmark, writes:

* ``m1_raw.json``          - full provenance and measured wall-clock results
* ``m1_deterministic.json`` - deterministic checks (no wall-clock timings)
* ``m1_report.md``         - paper/commercialization-ready comparison tables
* ``SHA256SUMS_m1.txt``    - SHA-256 checksums of the three artifacts

Examples
--------
Smoke::

    python scripts/run_m1_bench.py --profile smoke --out runlogs/m1_smoke_a

Full::

    python scripts/run_m1_bench.py --profile full --out paper/artifacts/m1_windows_full
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.pqc_e2e_pipeline import (  # noqa: E402
    DEFAULT_CONTEXT,
    DEFAULT_GRADE,
    MODE_CLASSIC_RSA_AES,
    MODES,
    NON_QKD_MODES,
    QKD_MODES,
    POLICY_FAIL_CLOSED,
    KEMBackend,
    PQCE2EPipeline,
    build_kdf_info,
    deterministic_payload,
    resolve_kem_backend,
    run_fault_and_tamper_suite,
    run_invariant_checks,
)
from src.qkd014_sim import (  # noqa: E402
    KME014Client,
    KMEConfig,
    SimulatedKME,
    running_server,
)

KST = timezone(timedelta(hours=9))
SCHEMA_RAW = "open_qkd_pqc_e2e/m1_raw/v1"
SCHEMA_DETERMINISTIC = "open_qkd_pqc_e2e/m1_deterministic/v1"

PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "smoke": {
        "payload_sizes": [1024, 65536],
        "repeats": 5,
        "qkd_latencies_ms": [0.0, 5.0],
    },
    "full": {
        "payload_sizes": [256, 1024, 16384, 65536, 1048576],
        "repeats": 50,
        "qkd_latencies_ms": [0.0, 1.0, 5.0, 20.0, 50.0],
    },
}

QKD_SIMULATED_LATENCY_NOTE = (
    "qkd_latencies_ms is injected per standard ETSI GS QKD 014 HTTP request "
    "(enc_keys or dec_keys) as KMEConfig.latency_ms in the simulator. Each "
    "QKD-bearing envelope performs two requests (master enc_keys + slave "
    "dec_keys), so its simulated REST delay is 2 x qkd_rtt_ms. Non-QKD "
    "baselines are independent of QKD latency and run once (qkd_rtt_ms=null)."
)


# ---------------------------------------------------------------------------
# CLI parsing
# ---------------------------------------------------------------------------


def _parse_int_csv(text: str, *, name: str) -> list[int]:
    values: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            value = int(part)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid {name} value {part!r}") from exc
        if value <= 0:
            raise argparse.ArgumentTypeError(f"{name} values must be > 0")
        values.append(value)
    if not values:
        raise argparse.ArgumentTypeError(f"{name} must contain at least one value")
    return values


def _parse_float_csv(text: str, *, name: str) -> list[float]:
    values: list[float] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            value = float(part)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid {name} value {part!r}") from exc
        if not math.isfinite(value) or value < 0:
            raise argparse.ArgumentTypeError(f"{name} values must be finite and >= 0")
        values.append(value)
    if not values:
        raise argparse.ArgumentTypeError(f"{name} must contain at least one value")
    return values


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "M1 reproducible benchmark: ETSI GS QKD 014 simulator + ML-KEM-768 "
            "hybrid envelope pipeline and classic/PQC/QKD baselines."
        )
    )
    parser.add_argument("--profile", choices=("smoke", "full"), default="smoke")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output directory (default: runlogs/m1_<profile>)",
    )
    parser.add_argument("--seed", type=int, default=20261231)
    parser.add_argument(
        "--payload-sizes",
        default=None,
        help="comma-separated plaintext bytes (default: profile-specific)",
    )
    parser.add_argument(
        "--repeats", type=int, default=None, help="repeats per cell (default: profile-specific)"
    )
    parser.add_argument(
        "--qkd-latencies-ms",
        default=None,
        help="comma-separated simulated ETSI 014 REST RTT/latency values in ms",
    )
    parser.add_argument(
        "--kem-backend",
        choices=("auto", "cryptography", "kyber-py"),
        default="auto",
        help="ML-KEM-768 software backend (auto prefers cryptography native, then kyber-py)",
    )
    return parser


def _resolve_parameters(args: argparse.Namespace) -> dict[str, Any]:
    defaults = PROFILE_DEFAULTS[args.profile]
    payload_sizes = (
        _parse_int_csv(args.payload_sizes, name="payload-sizes")
        if args.payload_sizes is not None
        else list(defaults["payload_sizes"])
    )
    repeats = int(args.repeats) if args.repeats is not None else int(defaults["repeats"])
    if repeats <= 0:
        raise SystemExit("--repeats must be > 0")
    qkd_latencies_ms = (
        _parse_float_csv(args.qkd_latencies_ms, name="qkd-latencies-ms")
        if args.qkd_latencies_ms is not None
        else list(defaults["qkd_latencies_ms"])
    )
    return {
        "profile": args.profile,
        "seed": int(args.seed),
        "payload_sizes": payload_sizes,
        "repeats": repeats,
        "qkd_latencies_ms": qkd_latencies_ms,
        "kem_backend_requested": args.kem_backend,
        "grade": DEFAULT_GRADE,
        "context": DEFAULT_CONTEXT,
    }


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def now_kst_iso() -> str:
    return datetime.now(KST).isoformat(timespec="seconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_json(path: Path, obj: Any) -> bytes:
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    data = text.encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    return data


def _package_version(name: str) -> Optional[str]:
    try:
        return importlib.metadata.version(name)
    except Exception:
        return None


def _git_output(args: Sequence[str]) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()
    except Exception:
        return None


def collect_git_provenance() -> dict[str, Any]:
    commit = _git_output(["rev-parse", "HEAD"])
    branch = _git_output(["rev-parse", "--abbrev-ref", "HEAD"])
    status = _git_output(["status", "--porcelain", "--untracked-files=no"])
    return {
        "git_commit": commit or "unknown",
        "git_branch": branch or "unknown",
        "git_dirty_tracked": bool(status) if status is not None else None,
    }


def collect_provenance(
    *,
    params: dict[str, Any],
    backend: KEMBackend,
    started_kst: str,
    finished_kst: str,
    argv: Sequence[str],
) -> dict[str, Any]:
    provenance: dict[str, Any] = {
        "started_kst": started_kst,
        "finished_kst": finished_kst,
        "seed": params["seed"],
        "profile": params["profile"],
        "python": sys.version.split()[0],
        "python_full": sys.version.replace("\n", " "),
        "platform": platform.platform(),
        "platform_system": platform.system(),
        "platform_release": platform.release(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "kem_backend": backend.name,
        "kem_backend_requested": params["kem_backend_requested"],
        "cryptography_version": _package_version("cryptography"),
        "kyber_py_version": _package_version("kyber-py"),
        "qkd_simulator": {
            "implementation": "src/qkd014_sim.py (ETSI GS QKD 014 v1.1.1 simulator)",
            "master_sae_id": "MASTER-SAEA",
            "slave_sae_id": "SLAVE-SAEB",
            "key_size_bits": 256,
            "key_rate_bps": 0.0,
            "latency_injection": "KMEConfig.latency_ms (server-side sleep per standard request)",
            "qkd_latency_semantics": QKD_SIMULATED_LATENCY_NOTE,
        },
        "argv": list(argv),
        "cwd": str(Path.cwd()),
    }
    provenance.update(collect_git_provenance())
    return provenance


# ---------------------------------------------------------------------------
# Statistics and benchmark matrix
# ---------------------------------------------------------------------------


def _quantile(sorted_values: Sequence[float], p: float) -> float:
    n = len(sorted_values)
    if n == 0:
        raise ValueError("no samples")
    if n == 1:
        return float(sorted_values[0])
    pos = (n - 1) * p
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_values[lo])
    return float(sorted_values[lo]) + (
        float(sorted_values[hi]) - float(sorted_values[lo])
    ) * (pos - lo)


def summarize_latency(samples_ms: Sequence[float]) -> dict[str, Any]:
    values = sorted(float(v) for v in samples_ms)
    q1 = _quantile(values, 0.25)
    median = _quantile(values, 0.50)
    q3 = _quantile(values, 0.75)
    p95 = _quantile(values, 0.95)
    p99 = _quantile(values, 0.99)
    return {
        "n": len(values),
        "median_ms": round(median, 6),
        "q1_ms": round(q1, 6),
        "q3_ms": round(q3, 6),
        "iqr_ms": round(q3 - q1, 6),
        "p95_ms": round(p95, 6),
        "p99_ms": round(p99, 6),
        "min_ms": round(values[0], 6),
        "max_ms": round(values[-1], 6),
        "mean_ms": round(sum(values) / len(values), 6),
    }


def prepare_payloads(
    seed: int, payload_sizes: Sequence[int], repeats: int
) -> dict[int, list[bytes]]:
    payloads: dict[int, list[bytes]] = {}
    for size in payload_sizes:
        payloads[size] = [
            deterministic_payload(seed, f"matrix|{size}|{repeat}", size)
            for repeat in range(repeats)
        ]
    return payloads


def _pool_plan(params: dict[str, Any]) -> dict[str, Any]:
    payload_sizes = params["payload_sizes"]
    repeats = params["repeats"]
    qkd_latencies = params["qkd_latencies_ms"]
    qkd_ops_per_latency = len(QKD_MODES) * len(payload_sizes) * repeats
    initial_keys = qkd_ops_per_latency + max(64, qkd_ops_per_latency // 10)
    max_keys = max(1024, initial_keys)
    non_qkd_ops = len(NON_QKD_MODES) * len(payload_sizes) * repeats
    return {
        "qkd_modes": list(QKD_MODES),
        "non_qkd_modes": list(NON_QKD_MODES),
        "qkd_operations_per_latency_level": qkd_ops_per_latency,
        "qkd_operations_total": qkd_ops_per_latency * len(qkd_latencies),
        "non_qkd_operations_total": non_qkd_ops,
        "total_operations": qkd_ops_per_latency * len(qkd_latencies) + non_qkd_ops,
        "qkd_requests_per_envelope": 2,
        "keys_consumed_per_qkd_envelope": 1,
        "keys_retrieved_per_qkd_envelope": 1,
        "initial_keys_per_latency_server": initial_keys,
        "max_key_count_per_latency_server": max_keys,
        "expected_pool_remaining_per_latency_server": initial_keys
        - qkd_ops_per_latency,
        "normal_matrix_exhaustion_expected": False,
        "matrix_cells": (
            len(NON_QKD_MODES) * len(payload_sizes)
            + len(QKD_MODES) * len(payload_sizes) * len(qkd_latencies)
        ),
    }


def run_cell(
    pipeline: PQCE2EPipeline,
    *,
    mode: str,
    qkd_rtt_ms: Optional[float],
    payload_size: int,
    repeats: int,
    payloads: Sequence[bytes],
    grade: str,
    context: str,
) -> dict[str, Any]:
    e2e_ms: list[float] = []
    encrypt_ms: list[float] = []
    decrypt_ms: list[float] = []
    roundtrip_pass = 0
    accounting_ok = True
    key_id_binding_ok = True
    kdf_context_binding_ok = True
    no_fallback_ok = True
    envelope_bytes: Optional[int] = None
    accounting_first: Optional[dict[str, int]] = None

    if len(payloads) < repeats:
        raise ValueError("not enough prepared payloads for repeats")

    for repeat in range(repeats):
        payload = payloads[repeat]
        t0 = time.perf_counter_ns()
        env = pipeline.encrypt(
            payload,
            mode,
            grade=grade,
            context=context,
            qkd_policy=POLICY_FAIL_CLOSED,
        )
        t1 = time.perf_counter_ns()
        raw = env.to_bytes()
        decrypted = pipeline.decrypt(
            raw,
            expected_mode=mode,
            expected_context=context,
            expected_grade=grade,
        )
        t2 = time.perf_counter_ns()

        encrypt_ms.append((t1 - t0) / 1_000_000.0)
        decrypt_ms.append((t2 - t1) / 1_000_000.0)
        e2e_ms.append((t2 - t0) / 1_000_000.0)
        if decrypted == payload:
            roundtrip_pass += 1

        accounting = env.size_accounting()
        if envelope_bytes is None:
            envelope_bytes = len(raw)
            accounting_first = accounting
        elif len(raw) != envelope_bytes:
            accounting_ok = False
        if not (
            accounting["total_accounted_bytes"] == len(raw)
            and accounting["envelope_bytes"] == len(raw)
            and accounting["overhead_bytes"] == len(raw) - len(payload)
            and len(raw) == envelope_bytes
        ):
            accounting_ok = False

        header = env.header
        if not (
            header["mode"] == mode
            and header["fallback_from"] == ""
            and header["fallback_reason"] == ""
        ):
            no_fallback_ok = False
        if mode in QKD_MODES:
            if not (bool(header["key_id"]) and len(header["key_id"]) == 36):
                key_id_binding_ok = False
        else:
            if header["key_id"] != "":
                key_id_binding_ok = False
        if mode != MODE_CLASSIC_RSA_AES:
            info = build_kdf_info(header).decode("utf-8")
            if not (context in info and grade in info and mode in info):
                kdf_context_binding_ok = False
            if mode in QKD_MODES and header["key_id"] not in info:
                kdf_context_binding_ok = False

    assert envelope_bytes is not None and accounting_first is not None
    total_e2e_s = sum(e2e_ms) / 1000.0
    total_payload_bytes = sum(len(payloads[r]) for r in range(repeats))
    throughput_ops_s = repeats / total_e2e_s if total_e2e_s > 0 else None
    throughput_mib_s = (
        (total_payload_bytes / (1024.0 * 1024.0)) / total_e2e_s
        if total_e2e_s > 0
        else None
    )
    overhead_bytes = envelope_bytes - payload_size
    return {
        "mode": mode,
        "qkd_rtt_ms": qkd_rtt_ms,
        "payload_size": payload_size,
        "repeats": repeats,
        "grade": grade,
        "context": context,
        "latency_ms": summarize_latency(e2e_ms),
        "encrypt_latency_ms": summarize_latency(encrypt_ms),
        "decrypt_latency_ms": summarize_latency(decrypt_ms),
        "throughput_ops_s": (
            round(throughput_ops_s, 6) if throughput_ops_s is not None else None
        ),
        "throughput_mib_s": (
            round(throughput_mib_s, 6) if throughput_mib_s is not None else None
        ),
        "envelope_bytes": envelope_bytes,
        "overhead_bytes": overhead_bytes,
        "overhead_pct": (
            round(overhead_bytes / payload_size * 100.0, 6) if payload_size else None
        ),
        "size_accounting": accounting_first,
        "roundtrip_pass_count": roundtrip_pass,
        "roundtrip_ok": roundtrip_pass == repeats,
        "size_accounting_ok": bool(accounting_ok),
        "key_id_binding_ok": bool(key_id_binding_ok),
        "kdf_context_binding_ok": bool(kdf_context_binding_ok),
        "no_fallback_ok": bool(no_fallback_ok),
        "samples_e2e_ms": [round(v, 6) for v in e2e_ms],
        "qkd_keys_consumed": repeats if mode in QKD_MODES else 0,
        "qkd_keys_retrieved": repeats if mode in QKD_MODES else 0,
    }


def run_timing_matrix(
    params: dict[str, Any],
    backend: KEMBackend,
    payloads: dict[int, list[bytes]],
    plan: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    payload_sizes: list[int] = params["payload_sizes"]
    repeats: int = params["repeats"]
    qkd_latencies: list[float] = params["qkd_latencies_ms"]
    grade: str = params["grade"]
    context: str = params["context"]
    cells: list[dict[str, Any]] = []

    # Non-QKD baselines: independent of QKD latency, run once each.
    pipeline_non_qkd = PQCE2EPipeline(kme_client=None, kem_backend=backend)
    for mode in NON_QKD_MODES:
        for size in payload_sizes:
            cells.append(
                run_cell(
                    pipeline_non_qkd,
                    mode=mode,
                    qkd_rtt_ms=None,
                    payload_size=size,
                    repeats=repeats,
                    payloads=payloads[size],
                    grade=grade,
                    context=context,
                )
            )

    pool_summaries: list[dict[str, Any]] = []
    initial_keys = int(plan["initial_keys_per_latency_server"])
    max_keys = int(plan["max_key_count_per_latency_server"])

    for latency_ms in qkd_latencies:
        cfg = KMEConfig(
            key_rate_bps=0.0,
            initial_key_count=initial_keys,
            max_key_count=max_keys,
            max_key_per_request=128,
            latency_ms=float(latency_ms),
            jitter_ms=0.0,
            include_status_extension=True,
        )
        kme = SimulatedKME(cfg)
        with running_server(kme, latency_sleep=True) as srv:
            client = KME014Client(srv.base_url, timeout=2.0)
            pipeline = PQCE2EPipeline(client, kem_backend=backend)
            for mode in QKD_MODES:
                before = client.metrics()
                for size in payload_sizes:
                    cells.append(
                        run_cell(
                            pipeline,
                            mode=mode,
                            qkd_rtt_ms=float(latency_ms),
                            payload_size=size,
                            repeats=repeats,
                            payloads=payloads[size],
                            grade=grade,
                            context=context,
                        )
                    )
                after = client.metrics()
                bm = before["metrics"]
                am = after["metrics"]
                operations = len(payload_sizes) * repeats
                issued_delta = am["keys_issued"] - bm["keys_issued"]
                retrieved_delta = am["keys_retrieved"] - bm["keys_retrieved"]
                insufficient_delta = (
                    am["enc_error_503_insufficient"]
                    - bm["enc_error_503_insufficient"]
                )
                outage_delta = am["enc_error_503_outage"] - bm["enc_error_503_outage"]
                pool_summaries.append(
                    {
                        "qkd_rtt_ms": float(latency_ms),
                        "mode": mode,
                        "operations": operations,
                        "keys_issued_delta": issued_delta,
                        "keys_retrieved_delta": retrieved_delta,
                        "enc_requests_delta": am["enc_requests"] - bm["enc_requests"],
                        "dec_requests_delta": am["dec_requests"] - bm["dec_requests"],
                        "enc_error_503_insufficient_delta": insufficient_delta,
                        "enc_error_503_outage_delta": outage_delta,
                        "keys_consumed_per_operation": (
                            round(issued_delta / operations, 6) if operations else None
                        ),
                        "pool_initial": initial_keys,
                        "pool_remaining_after_mode": after["stored_key_count"],
                        "depletion_observed": insufficient_delta > 0,
                        "exhausted": after["stored_key_count"] == 0,
                    }
                )
    return cells, pool_summaries


# ---------------------------------------------------------------------------
# Deterministic artifact
# ---------------------------------------------------------------------------


def build_deterministic_object(
    *,
    params: dict[str, Any],
    invariant_result: dict[str, Any],
    fault_result: dict[str, Any],
    plan: dict[str, Any],
) -> dict[str, Any]:
    seed = params["seed"]
    payload_sizes = params["payload_sizes"]
    payload_factory = {
        "rule": (
            "SHAKE-256(UTF8(f'{seed}|matrix|{size}|{repeat}')).digest(size); "
            "repeat index starts at 0"
        ),
        "payload_sha256_repeat0": {
            str(size): sha256_bytes(
                deterministic_payload(seed, f"matrix|{size}|0", size)
            )
            for size in payload_sizes
        },
    }
    checks_all = bool(invariant_result["all_passed"]) and bool(
        fault_result["summary"]["all_passed"]
    )
    return {
        "schema": SCHEMA_DETERMINISTIC,
        "profile": params["profile"],
        "seed": seed,
        "parameters": {
            "payload_sizes": list(payload_sizes),
            "repeats": params["repeats"],
            "qkd_latencies_ms": list(params["qkd_latencies_ms"]),
            "modes": list(MODES),
            "non_qkd_modes": list(NON_QKD_MODES),
            "qkd_modes": list(QKD_MODES),
            "grade": params["grade"],
            "context": params["context"],
            "qkd_simulated_latency_note": QKD_SIMULATED_LATENCY_NOTE,
        },
        "payload_factory": payload_factory,
        "qkd_pool_plan": dict(plan),
        "deterministic_invariants": invariant_result,
        "fault_and_tamper": fault_result,
        "checks": {
            "deterministic_invariants_all_passed": bool(
                invariant_result["all_passed"]
            ),
            "fault_and_tamper_all_passed": bool(fault_result["summary"]["all_passed"]),
            "all_passed": checks_all,
        },
    }


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------


def _md(value: Any) -> str:
    text = "n/a" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _fmt_num(value: Optional[float], digits: int = 3) -> str:
    if value is None:
        return "n/a"
    return f"{value:,.{digits}f}"


def _fmt_int(value: Optional[int]) -> str:
    if value is None:
        return "n/a"
    return f"{int(value):,}"


def _fmt_rtt(value: Optional[float]) -> str:
    if value is None:
        return "n/a"
    return f"{value:g}"


def render_report(
    raw: dict[str, Any],
    deterministic: dict[str, Any],
    deterministic_sha256: str,
) -> str:
    prov = raw["provenance"]
    params = raw["parameters"]
    results = raw["results"]
    inv = deterministic["deterministic_invariants"]
    fault = deterministic["fault_and_tamper"]
    plan = deterministic["qkd_pool_plan"]
    mode_order = {mode: index for index, mode in enumerate(MODES)}

    lines: list[str] = []
    lines.append("# M1 Benchmark Report — `open_qkd_pqc_e2e`")
    lines.append("")
    lines.append(
        "> **Scope (honest):** M1 measures a single-host, CPU-only software "
        "pipeline. The QKD KME is the ETSI GS QKD 014 v1.1.1 simulator "
        "(`src/qkd014_sim.py`, localhost HTTP/JSON) with simulated per-request "
        "RTT sleep; it is **not** physical QKD hardware or an optical link. "
        "ML-KEM-768 is a software backend, AES-256-GCM/HKDF-SHA-256 are software "
        "via `cryptography`, and QRNG is modelled by OS CSPRNG. No HSM, "
        "production KMS, WAN, or hardware acceleration is measured. Wall-clock "
        "latencies are exploratory M1 data, not the M3 sealed 10-seed experiment."
    )
    lines.append("")
    lines.append("## Provenance")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    prov_rows = [
        ("profile", prov.get("profile")),
        ("seed", prov.get("seed")),
        ("git_commit", prov.get("git_commit")),
        ("git_branch", prov.get("git_branch")),
        ("git_dirty_tracked", prov.get("git_dirty_tracked")),
        ("started_kst", prov.get("started_kst")),
        ("finished_kst", prov.get("finished_kst")),
        ("python", prov.get("python")),
        ("platform", prov.get("platform")),
        ("cpu_count", prov.get("cpu_count")),
        ("kem_backend", prov.get("kem_backend")),
        ("cryptography_version", prov.get("cryptography_version")),
        ("kyber_py_version", prov.get("kyber_py_version")),
    ]
    for key, value in prov_rows:
        lines.append(f"| `{key}` | {_md(value)} |")
    lines.append("")
    lines.append(
        f"Artifact checksum: `m1_deterministic.json` SHA-256 = "
        f"`{deterministic_sha256}`"
    )
    lines.append("")
    lines.append("## Configuration")
    lines.append("")
    lines.append(
        f"- Profile: `{params['profile']}`; seed: `{params['seed']}`; "
        f"repeats per cell: `{params['repeats']}`"
    )
    lines.append(
        "- Payload sizes (bytes): "
        + ", ".join(f"`{size}`" for size in params["payload_sizes"])
    )
    lines.append(
        "- Modes: "
        + ", ".join(f"`{mode}`" for mode in MODES)
    )
    lines.append(
        "- QKD simulated REST latency per standard request (ms): "
        + ", ".join(f"`{_fmt_rtt(v)}`" for v in params["qkd_latencies_ms"])
    )
    lines.append(
        f"- Fixed binding parameters: grade=`{params['grade']}`, "
        f"context=`{params['context']}`"
    )
    lines.append(
        "- QKD latency semantics: each standard ETSI 014 request "
        "(`enc_keys` or `dec_keys`) sleeps `qkd_rtt_ms` server-side; each "
        "QKD-bearing envelope performs 2 requests, so its simulated REST delay "
        "is `2 x qkd_rtt_ms`. Non-QKD modes do not use QKD and are reported "
        "once with `qkd_rtt_ms = n/a`."
    )
    lines.append("")

    # Latency and throughput table
    lines.append("## 1. End-to-end latency and throughput")
    lines.append("")
    lines.append(
        "E2E = envelope encryption + serialization + decryption/authentication "
        "of one payload on the same host (wall-clock). Throughput is computed "
        "from the sum of E2E times in each cell; MiB = 1,048,576 bytes. "
        "Quantiles use linear interpolation (R type 7 / NumPy default)."
    )
    lines.append("")
    lines.append(
        "| Mode | Payload (B) | QKD RTT/call (ms) | n | E2E median (ms) | "
        "IQR (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Throughput (MiB/s) |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    cells = sorted(
        results["cells"],
        key=lambda c: (
            mode_order.get(c["mode"], 99),
            c["payload_size"],
            -1.0 if c["qkd_rtt_ms"] is None else c["qkd_rtt_ms"],
        ),
    )
    for cell in cells:
        lat = cell["latency_ms"]
        lines.append(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                cell["mode"],
                _fmt_int(cell["payload_size"]),
                _fmt_rtt(cell["qkd_rtt_ms"]),
                cell["repeats"],
                _fmt_num(lat["median_ms"], 3),
                _fmt_num(lat["iqr_ms"], 3),
                _fmt_num(lat["p95_ms"], 3),
                _fmt_num(lat["p99_ms"], 3),
                _fmt_num(cell["throughput_ops_s"], 2),
                _fmt_num(cell["throughput_mib_s"], 3),
            )
        )
    lines.append("")

    # Envelope overhead table
    lines.append("## 2. Envelope byte overhead and accounting")
    lines.append("")
    lines.append(
        "All numbers are exact serialized bytes of the version-1 binary "
        "envelope. `Frame+nonce+tag` = 22 framing bytes + 12 payload nonce + "
        "16 GCM tag = 50 bytes. Overhead = header + KEM ciphertext + wrapped "
        "DEK + wrap nonce + 50. The invariant suite verifies that the components "
        "sum exactly to the envelope length."
    )
    lines.append("")
    lines.append(
        "| Mode | Payload (B) | Envelope (B) | Overhead (B) | Overhead (%) | "
        "Header (B) | KEM ct (B) | Wrapped DEK (B) | Wrap nonce (B) | "
        "Frame+nonce+tag (B) |"
    )
    lines.append(
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    inv_rows = sorted(
        inv["rows"],
        key=lambda row: (mode_order.get(row["mode"], 99), row["payload_size"]),
    )
    for row in inv_rows:
        acc = row["size_accounting"]
        fixed = acc["framing_bytes"] + acc["payload_nonce_bytes"] + acc["gcm_tag_bytes"]
        lines.append(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                row["mode"],
                _fmt_int(row["payload_size"]),
                _fmt_int(row["envelope_bytes"]),
                _fmt_int(row["overhead_bytes"]),
                _fmt_num(row["overhead_pct"], 3),
                _fmt_int(acc["header_bytes"]),
                _fmt_int(acc["kem_ciphertext_bytes"]),
                _fmt_int(acc["wrapped_key_bytes"]),
                _fmt_int(acc["wrap_nonce_bytes"]),
                _fmt_int(fixed),
            )
        )
    lines.append("")

    # QKD pool
    lines.append("## 3. QKD key pool consumption and exhaustion behaviour")
    lines.append("")
    lines.append(
        "Plan: each latency level gets a fresh KME server with "
        f"`{_fmt_int(plan['initial_keys_per_latency_server'])}` initial keys "
        f"(capacity `{_fmt_int(plan['max_key_count_per_latency_server'])}`), "
        f"`{_fmt_int(plan['qkd_operations_per_latency_level'])}` QKD envelopes, "
        f"and expected remaining `{_fmt_int(plan['expected_pool_remaining_per_latency_server'])}` "
        "keys. Each QKD envelope consumes 1 key via `enc_keys` and retrieves 1 "
        "key via `dec_keys`; the normal matrix is therefore sized so exhaustion "
        "is not expected (exhaustion is tested separately below)."
    )
    lines.append("")
    lines.append(
        "| QKD RTT/call (ms) | Mode | Operations | Keys issued (delta) | "
        "Keys retrieved (delta) | enc_keys 503 insufficient (delta) | "
        "Server pool remaining after mode | Exhausted | Keys consumed/op |"
    )
    lines.append(
        "| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |"
    )
    pool_rows = sorted(
        results["qkd_pool"],
        key=lambda row: (row["qkd_rtt_ms"], mode_order.get(row["mode"], 99)),
    )
    for row in pool_rows:
        lines.append(
            "| {} | `{}` | {} | {} | {} | {} | {} | {} | {} |".format(
                _fmt_rtt(row["qkd_rtt_ms"]),
                row["mode"],
                _fmt_int(row["operations"]),
                _fmt_int(row["keys_issued_delta"]),
                _fmt_int(row["keys_retrieved_delta"]),
                _fmt_int(row["enc_error_503_insufficient_delta"]),
                _fmt_int(row["pool_remaining_after_mode"]),
                "yes" if row["exhausted"] else "no",
                _fmt_num(row["keys_consumed_per_operation"], 3),
            )
        )
    lines.append("")

    # Fault/degradation
    lines.append("### 3.1 Fault / degradation scenarios")
    lines.append("")
    lines.append(
        f"Fault/degradation checks: **{fault['qkd_degradation']['passed']}/"
        f"{fault['qkd_degradation']['total']}** passed. `fail_closed` raises "
        "`QKDFailClosedError` without producing an envelope; "
        "`graceful_failover` permits only `hybrid_qkd_pqc` to degrade to "
        "`pqc_only` with authenticated fallback metadata, while `qkd014_only` "
        "still fails closed because it has no PQC share."
    )
    lines.append("")
    lines.append(
        "| Scenario | Mode | Policy | Expected | Observed | Reason | Result |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for row in fault["qkd_degradation"]["cases"]:
        lines.append(
            "| {} | `{}` | `{}` | `{}` | `{}` | `{}` | {} |".format(
                _md(row["scenario"]),
                row["mode"],
                row["policy"],
                row["expected"],
                row["observed"],
                row["reason"],
                "PASS" if row["pass"] else "FAIL",
            )
        )
    lines.append("")

    # Tamper
    lines.append("### 3.2 Tamper / binding fail-closed verification")
    lines.append("")
    lines.append(
        f"Tamper checks: **{fault['tamper_fail_closed']['passed']}/"
        f"{fault['tamper_fail_closed']['total']}** passed (every tampered or "
        "mismatched envelope must raise a `PipelineError`, never return plaintext)."
    )
    lines.append("")
    lines.append("| Mode | Tamper case | Expected | Observed | Result |")
    lines.append("| --- | --- | --- | --- | --- |")
    for row in fault["tamper_fail_closed"]["cases"]:
        lines.append(
            "| `{}` | `{}` | `{}` | `{}` | {} |".format(
                row["mode"],
                row["case"],
                row["expected"],
                row["observed"],
                "PASS" if row["pass"] else "FAIL",
            )
        )
    lines.append("")

    # Invariants
    lines.append("### 3.3 Deterministic byte-level invariants")
    lines.append("")
    lines.append(
        f"Invariant checks: **{inv['checks_passed']}/{inv['checks_total']}** "
        "passed. Each row checks round-trip equality (`decrypted == plaintext`), "
        "exact envelope size accounting, `key_ID` binding, and KDF context "
        "binding."
    )
    lines.append("")
    lines.append(
        "| Mode | Payload (B) | Round-trip | Size accounting | key_ID binding | "
        "KDF context binding | Payload SHA-256 |"
    )
    lines.append("| --- | ---: | --- | --- | --- | --- | --- |")
    for row in inv_rows:
        lines.append(
            "| `{}` | {} | {} | {} | {} | {} | `{}` |".format(
                row["mode"],
                _fmt_int(row["payload_size"]),
                "PASS" if row["roundtrip_ok"] else "FAIL",
                "PASS" if row["envelope_size_accounting_ok"] else "FAIL",
                "PASS" if row["key_id_binding_ok"] else "FAIL",
                "PASS" if row["kdf_context_binding_ok"] else "FAIL",
                row["payload_sha256"],
            )
        )
    lines.append("")
    lines.append("## Notes for paper / commercialization use")
    lines.append("")
    lines.append(
        "- These are M1 exploratory single-host measurements; preserve "
        "`m1_raw.json` and `m1_deterministic.json` together with "
        "`SHA256SUMS_m1.txt` when citing numbers."
    )
    lines.append(
        "- Latency includes Python, cryptography and localhost HTTP/JSON server "
        "thread overhead plus the injected QKD REST sleep; it is not a WAN or "
        "QKD-hardware latency claim."
    )
    lines.append(
        "- The hybrid combiner is `HKDF-SHA-256(salt=SHA-256(kem_ciphertext), "
        "ikm=QKD_key XOR ML-KEM_shared_secret, info=canonical JSON binding "
        "mode/key_ID/grade/context)`. Both shares are required to unwrap the "
        "envelope DEK; a formal security proof is out of scope for M1."
    )
    lines.append(
        "- No key material is written to any M1 artifact; outputs contain only "
        "counts, byte sizes, timings, digests and deterministic check outcomes."
    )
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    parser = build_arg_parser()
    args = parser.parse_args(args_list)
    params = _resolve_parameters(args)
    if args.out is None:
        out_dir = Path("runlogs") / f"m1_{params['profile']}"
    else:
        out_dir = Path(args.out)
    out_dir = out_dir.expanduser()

    started_kst = now_kst_iso()
    backend = resolve_kem_backend(args.kem_backend)
    plan = _pool_plan(params)

    invariant_result = run_invariant_checks(
        params["payload_sizes"],
        seed=params["seed"],
        kem_backend=backend,
        grade=params["grade"],
        context=params["context"],
    )
    fault_result = run_fault_and_tamper_suite(
        kem_backend=backend,
        seed=params["seed"],
        grade=params["grade"],
        context=params["context"],
    )
    deterministic = build_deterministic_object(
        params=params,
        invariant_result=invariant_result,
        fault_result=fault_result,
        plan=plan,
    )
    deterministic_data = (
        json.dumps(deterministic, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    deterministic_sha256 = sha256_bytes(deterministic_data)

    payloads = prepare_payloads(
        params["seed"], params["payload_sizes"], params["repeats"]
    )
    cells, pool_summaries = run_timing_matrix(params, backend, payloads, plan)
    finished_kst = now_kst_iso()

    provenance = collect_provenance(
        params=params,
        backend=backend,
        started_kst=started_kst,
        finished_kst=finished_kst,
        argv=(sys.argv if argv is None else ["scripts/run_m1_bench.py", *args_list]),
    )
    raw = {
        "schema": SCHEMA_RAW,
        "provenance": provenance,
        "parameters": params,
        "results": {
            "cells": cells,
            "qkd_pool": pool_summaries,
            "qkd_pool_plan": plan,
            "payload_factory": deterministic["payload_factory"],
        },
        "deterministic_sha256": deterministic_sha256,
        "deterministic_checks": deterministic,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "m1_raw.json"
    det_path = out_dir / "m1_deterministic.json"
    report_path = out_dir / "m1_report.md"
    sums_path = out_dir / "SHA256SUMS_m1.txt"

    # Write deterministic file from the exact bytes that were hashed.
    with open(det_path, "wb") as handle:
        handle.write(deterministic_data)
    write_json(raw_path, raw)
    report_text = render_report(raw, deterministic, deterministic_sha256)
    write_text_lf(report_path, report_text)

    sums_lines = []
    for name, path in (
        ("m1_raw.json", raw_path),
        ("m1_deterministic.json", det_path),
        ("m1_report.md", report_path),
    ):
        digest = sha256_bytes(path.read_bytes())
        sums_lines.append(f"{digest}  {name}")
    write_text_lf(sums_path, "\n".join(sums_lines) + "\n")

    all_passed = bool(deterministic["checks"]["all_passed"]) and all(
        cell["roundtrip_ok"]
        and cell["size_accounting_ok"]
        and cell["key_id_binding_ok"]
        and cell["kdf_context_binding_ok"]
        and cell["no_fallback_ok"]
        for cell in cells
    )
    print(f"M1 benchmark profile={params['profile']} seed={params['seed']}")
    print(f"kem_backend={backend.name}")
    print(f"out={out_dir}")
    print(
        "deterministic invariants: "
        f"{invariant_result['checks_passed']}/{invariant_result['checks_total']}; "
        f"fault: {fault_result['qkd_degradation']['passed']}/"
        f"{fault_result['qkd_degradation']['total']}; "
        f"tamper: {fault_result['tamper_fail_closed']['passed']}/"
        f"{fault_result['tamper_fail_closed']['total']}"
    )
    print(f"m1_deterministic.json SHA-256: {deterministic_sha256}")
    print(f"matrix cells: {len(cells)}; all_passed={all_passed}")
    print("files:")
    for path in (raw_path, det_path, report_path, sums_path):
        print(f"  {path}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
