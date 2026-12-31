"""Unit tests for the M1 hybrid QKD-014/PQC envelope pipeline."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from src.pqc_e2e_pipeline import (
    MODE_CLASSIC_RSA_AES,
    MODE_HYBRID_QKD_PQC,
    MODE_PQC_ONLY,
    MODE_QKD014_ONLY,
    MODES,
    QKD_MODES,
    POLICY_FAIL_CLOSED,
    POLICY_GRACEFUL_FAILOVER,
    ContextBindingError,
    DecryptionError,
    Envelope,
    EnvelopeFormatError,
    GradeBindingError,
    KeyBindingError,
    PQCE2EPipeline,
    PipelineError,
    QKDFailClosedError,
    QKDUnavailableError,
    build_kdf_info,
    canonical_header_bytes,
    derive_kek_hybrid,
    derive_kek_pqc_only,
    deterministic_payload,
    run_fault_and_tamper_suite,
    run_invariant_checks,
)
from src.qkd014_sim import KME014Client, KMEConfig, SimulatedKME, running_server


def make_cfg(initial=128, **overrides):
    base = dict(
        key_rate_bps=0.0,
        initial_key_count=initial,
        max_key_count=max(1024, initial),
        max_key_per_request=8,
    )
    base.update(overrides)
    return KMEConfig(**base)


@pytest.fixture(scope="module")
def shared_env():
    kme = SimulatedKME(make_cfg(initial=256))
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend="auto")
        yield srv, client, pipeline


@pytest.fixture()
def small_qkd_env():
    """One-key KME server for exhaustion tests (function-scoped)."""
    kme = SimulatedKME(
        make_cfg(initial=1, key_rate_bps=0.0, max_key_count=4)
    )
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend="auto")
        yield srv, client, pipeline


def _flip_first_byte(data: bytes) -> bytes:
    return bytes([data[0] ^ 0x01]) + data[1:]


def _flip_last_byte(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 0x01])


# ---------------------------------------------------------------------------
# All four modes: round-trip and envelope accounting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("payload_size", [1, 1024, 65537])
def test_roundtrip_all_modes(shared_env, mode, payload_size):
    _, _, pipeline = shared_env
    payload = deterministic_payload(
        20261231, f"unit|{mode}|{payload_size}", payload_size
    )
    env = pipeline.encrypt(payload, mode, grade="G2", context="unit/context")
    raw = env.to_bytes()

    parsed = Envelope.from_bytes(raw)
    assert parsed.to_bytes() == raw
    assert parsed.mode == mode

    decrypted = pipeline.decrypt(
        raw,
        expected_mode=mode,
        expected_context="unit/context",
        expected_grade="G2",
    )
    assert decrypted == payload
    header = parsed.header
    assert header["mode"] == mode
    assert header["grade"] == "G2"
    assert header["context"] == "unit/context"
    assert header["aead"] == "AES-256-GCM"
    if mode in QKD_MODES:
        assert len(header["key_id"]) == 36
        assert header["key_id"] in build_kdf_info(header).decode("utf-8")
    else:
        assert header["key_id"] == ""

    acc = env.size_accounting()
    assert acc["envelope_bytes"] == len(raw)
    assert acc["overhead_bytes"] == len(raw) - payload_size
    assert acc["total_accounted_bytes"] == len(raw)
    assert acc["framing_bytes"] == 22
    assert acc["payload_ciphertext_bytes"] == payload_size
    assert acc["gcm_tag_bytes"] == 16


def test_envelope_size_accounting_components(shared_env):
    _, _, pipeline = shared_env
    payload = b"x" * 257
    expected = {
        MODE_CLASSIC_RSA_AES: (0, 0, 256),
        MODE_PQC_ONLY: (1088, 12, 48),
        MODE_QKD014_ONLY: (0, 12, 48),
        MODE_HYBRID_QKD_PQC: (1088, 12, 48),
    }
    for mode, (kem_bytes, wrap_nonce_bytes, wrapped_bytes) in expected.items():
        env = pipeline.encrypt(payload, mode)
        acc = env.size_accounting()
        assert acc["kem_ciphertext_bytes"] == kem_bytes
        assert acc["wrap_nonce_bytes"] == wrap_nonce_bytes
        assert acc["wrapped_key_bytes"] == wrapped_bytes
        assert acc["payload_nonce_bytes"] == 12
        assert acc["total_accounted_bytes"] == acc["envelope_bytes"]
        assert (
            acc["header_bytes"]
            + acc["kem_ciphertext_bytes"]
            + acc["wrap_nonce_bytes"]
            + acc["wrapped_key_bytes"]
            + acc["framing_bytes"]
            + acc["payload_nonce_bytes"]
            + acc["gcm_tag_bytes"]
            + len(payload)
            == acc["envelope_bytes"]
        )


# ---------------------------------------------------------------------------
# KDF context binding and hybrid combiner
# ---------------------------------------------------------------------------


def test_kdf_binding_and_hybrid_combiner():
    header_a = {
        "mode": MODE_HYBRID_QKD_PQC,
        "key_id": "key-id-a",
        "grade": "G1",
        "context": "ctx-a",
    }
    header_b = dict(header_a, key_id="key-id-b")
    header_ctx = dict(header_a, context="ctx-b")

    assert build_kdf_info(header_a) != build_kdf_info(header_b)
    assert build_kdf_info(header_a) != build_kdf_info(header_ctx)

    qkd_key = bytes(range(32))
    shared_secret = bytes(reversed(range(32)))
    kem_ct = b"k" * 1088

    kek = derive_kek_hybrid(qkd_key, shared_secret, kem_ct, header_a)
    assert len(kek) == 32
    assert kek == derive_kek_hybrid(qkd_key, shared_secret, kem_ct, header_a)
    assert kek != derive_kek_hybrid(qkd_key, shared_secret, kem_ct, header_b)
    assert kek != derive_kek_hybrid(bytes(32), shared_secret, kem_ct, header_a)
    assert kek != derive_kek_hybrid(qkd_key, bytes(32), kem_ct, header_a)
    assert kek != derive_kek_hybrid(qkd_key, shared_secret, b"d" * 1088, header_a)
    assert kek != derive_kek_pqc_only(shared_secret, kem_ct, header_a)


@pytest.mark.parametrize("mode", QKD_MODES)
def test_key_id_binding_and_swapped_key_id(shared_env, mode):
    _, _, pipeline = shared_env
    payload = b"key-id-binding"
    env_a = pipeline.encrypt(payload, mode)
    env_b = pipeline.encrypt(payload, mode)
    assert env_a.key_id and env_b.key_id
    assert env_a.key_id != env_b.key_id
    assert env_a.key_id.encode("utf-8") in build_kdf_info(env_a.header)

    raw_a = env_a.to_bytes()
    with pytest.raises(KeyBindingError):
        pipeline.decrypt(raw_a, expected_key_id=env_b.key_id)

    # Swap in another *valid* key_ID: KME retrieval succeeds for that key,
    # but KDF info/AAD binding makes unwrap fail closed.
    header = env_a.header
    header["key_id"] = env_b.key_id
    swapped = replace(
        env_a, header_bytes=canonical_header_bytes(header)
    ).to_bytes()
    with pytest.raises(DecryptionError):
        pipeline.decrypt(swapped)

    # Unknown key_ID fails at KME retrieval (still a PipelineError).
    env_c = pipeline.encrypt(payload, mode)
    header_c = env_c.header
    header_c["key_id"] = "00000000-0000-0000-0000-000000000000"
    unknown = replace(
        env_c, header_bytes=canonical_header_bytes(header_c)
    ).to_bytes()
    with pytest.raises(QKDUnavailableError):
        pipeline.decrypt(unknown)


# ---------------------------------------------------------------------------
# Tamper fail-closed checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_tampered_ciphertext_and_wrapped_key_fail_closed(shared_env, mode):
    _, _, pipeline = shared_env
    payload = b"tamper-payload"
    env = pipeline.encrypt(payload, mode)
    corrupted = replace(
        env, ciphertext=_flip_last_byte(env.ciphertext)
    ).to_bytes()
    with pytest.raises(DecryptionError):
        pipeline.decrypt(corrupted)

    env2 = pipeline.encrypt(payload, mode)
    bad_wrap = replace(
        env2, wrapped_key=_flip_first_byte(env2.wrapped_key)
    ).to_bytes()
    with pytest.raises(DecryptionError):
        pipeline.decrypt(bad_wrap)


@pytest.mark.parametrize("mode", MODES)
def test_context_grade_key_id_and_format_fail_closed(shared_env, mode):
    _, _, pipeline = shared_env
    env = pipeline.encrypt(b"binding", mode, grade="G1", context="ctx/alpha")
    raw = env.to_bytes()

    with pytest.raises(ContextBindingError):
        pipeline.decrypt(raw, expected_context="ctx/beta")
    with pytest.raises(GradeBindingError):
        pipeline.decrypt(raw, expected_grade="G0")
    with pytest.raises(KeyBindingError):
        pipeline.decrypt(raw, expected_key_id="not-the-id")
    with pytest.raises(EnvelopeFormatError):
        pipeline.decrypt(raw[:-1])
    with pytest.raises(EnvelopeFormatError):
        pipeline.decrypt(raw + b"\x00")

    # Tampered header context must fail even without an expected_context.
    env2 = pipeline.encrypt(b"binding", mode, grade="G1", context="ctx/alpha")
    header2 = env2.header
    header2["context"] = "ctx/tampered"
    with pytest.raises(DecryptionError):
        pipeline.decrypt(
            replace(env2, header_bytes=canonical_header_bytes(header2)).to_bytes()
        )

    # Tampered header grade must fail closed too.
    env3 = pipeline.encrypt(b"binding", mode, grade="G1", context="ctx/alpha")
    header3 = env3.header
    header3["grade"] = "G2"
    with pytest.raises(DecryptionError):
        pipeline.decrypt(
            replace(env3, header_bytes=canonical_header_bytes(header3)).to_bytes()
        )


@pytest.mark.parametrize("mode", [MODE_PQC_ONLY, MODE_HYBRID_QKD_PQC])
def test_tampered_kem_ciphertext_fails_closed(shared_env, mode):
    _, _, pipeline = shared_env
    env = pipeline.encrypt(b"kem-tamper", mode)
    tampered = replace(
        env, kem_ciphertext=_flip_first_byte(env.kem_ciphertext)
    ).to_bytes()
    with pytest.raises(DecryptionError):
        pipeline.decrypt(tampered)


def test_envelope_parser_rejects_bad_magic_and_version(shared_env):
    _, _, pipeline = shared_env
    raw = pipeline.encrypt(b"parse", MODE_PQC_ONLY).to_bytes()
    assert raw[:4] == b"QPE1"
    with pytest.raises(EnvelopeFormatError):
        Envelope.from_bytes(b"NOPE" + raw[4:])
    with pytest.raises(EnvelopeFormatError):
        Envelope.from_bytes(raw[:4] + b"\x02" + raw[5:])
    with pytest.raises(EnvelopeFormatError):
        Envelope.from_bytes(raw[:10])


# ---------------------------------------------------------------------------
# QKD exhaustion / outage / link-down behaviour
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", QKD_MODES)
def test_qkd_exhaustion_fail_closed(small_qkd_env, mode):
    _, client, pipeline = small_qkd_env
    payload = b"exhaust-fail-closed"
    env1 = pipeline.encrypt(payload, mode, qkd_policy=POLICY_FAIL_CLOSED)
    assert pipeline.decrypt(env1.to_bytes(), expected_mode=mode) == payload

    with pytest.raises(QKDFailClosedError) as excinfo:
        pipeline.encrypt(payload, mode, qkd_policy=POLICY_FAIL_CLOSED)
    assert excinfo.value.reason == "qkd_insufficient_keys"
    assert excinfo.value.fallback_available == (mode == MODE_HYBRID_QKD_PQC)
    assert client.metrics()["metrics"]["enc_error_503_insufficient"] >= 1


def test_qkd_exhaustion_hybrid_graceful_failover(small_qkd_env):
    _, client, pipeline = small_qkd_env
    payload = b"exhaust-graceful"
    env1 = pipeline.encrypt(
        payload, MODE_HYBRID_QKD_PQC, qkd_policy=POLICY_GRACEFUL_FAILOVER
    )
    assert env1.header["mode"] == MODE_HYBRID_QKD_PQC
    assert pipeline.decrypt(env1.to_bytes(), expected_mode=MODE_HYBRID_QKD_PQC) == payload

    for _ in range(2):
        env2 = pipeline.encrypt(
            payload, MODE_HYBRID_QKD_PQC, qkd_policy=POLICY_GRACEFUL_FAILOVER
        )
        header = env2.header
        assert header["mode"] == MODE_PQC_ONLY
        assert header["fallback_from"] == MODE_HYBRID_QKD_PQC
        assert header["fallback_reason"] == "qkd_insufficient_keys"
        assert header["key_id"] == ""
        assert pipeline.decrypt(env2.to_bytes(), expected_mode=MODE_PQC_ONLY) == payload
    assert client.metrics()["metrics"]["enc_error_503_insufficient"] == 2


def test_qkd_exhaustion_qkd014_only_graceful_still_fails_closed(small_qkd_env):
    _, _, pipeline = small_qkd_env
    payload = b"qkd-only-no-fallback"
    env1 = pipeline.encrypt(payload, MODE_QKD014_ONLY, qkd_policy=POLICY_GRACEFUL_FAILOVER)
    assert pipeline.decrypt(env1.to_bytes()) == payload
    with pytest.raises(QKDFailClosedError) as excinfo:
        pipeline.encrypt(
            payload, MODE_QKD014_ONLY, qkd_policy=POLICY_GRACEFUL_FAILOVER
        )
    assert excinfo.value.reason == "qkd_insufficient_keys"
    assert excinfo.value.fallback_available is False


def test_kme_outage_policy_and_recovery():
    kme = SimulatedKME(make_cfg(initial=4, key_rate_bps=0.0, max_key_count=8))
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend="auto")
        client.fault(outage=True, duration_s=10.0)

        env = pipeline.encrypt(
            b"outage", MODE_HYBRID_QKD_PQC, qkd_policy=POLICY_GRACEFUL_FAILOVER
        )
        assert env.header["mode"] == MODE_PQC_ONLY
        assert env.header["fallback_from"] == MODE_HYBRID_QKD_PQC
        assert env.header["fallback_reason"] == "qkd_kme_outage"
        assert pipeline.decrypt(env.to_bytes()) == b"outage"

        with pytest.raises(QKDFailClosedError) as excinfo:
            pipeline.encrypt(
                b"outage", MODE_HYBRID_QKD_PQC, qkd_policy=POLICY_FAIL_CLOSED
            )
        assert excinfo.value.reason == "qkd_kme_outage"

        with pytest.raises(QKDFailClosedError) as excinfo2:
            pipeline.encrypt(
                b"outage", MODE_QKD014_ONLY, qkd_policy=POLICY_GRACEFUL_FAILOVER
            )
        assert excinfo2.value.reason == "qkd_kme_outage"
        assert excinfo2.value.fallback_available is False

        env_pqc = pipeline.encrypt(b"outage-pqc", MODE_PQC_ONLY)
        assert pipeline.decrypt(env_pqc.to_bytes()) == b"outage-pqc"

        client.advance(10.0)  # expire the simulated outage
        env_recovered = pipeline.encrypt(
            b"recovered", MODE_HYBRID_QKD_PQC, qkd_policy=POLICY_FAIL_CLOSED
        )
        assert env_recovered.header["mode"] == MODE_HYBRID_QKD_PQC
        assert pipeline.decrypt(env_recovered.to_bytes()) == b"recovered"


def test_link_down_buffer_drain_then_fail_closed_or_fallback():
    cfg = make_cfg(
        initial=1, key_rate_bps=256.0, max_key_count=4, max_key_per_request=8
    )
    kme = SimulatedKME(cfg)
    with running_server(kme, latency_sleep=False) as srv:
        client = KME014Client(srv.base_url, timeout=2.0)
        pipeline = PQCE2EPipeline(client, kem_backend="auto")
        client.fault(link_down=True, duration_s=60.0)
        status = client.status()
        assert status["status_extension"]["simulator"]["link_up"] is False

        env1 = pipeline.encrypt(b"buffered-key", MODE_HYBRID_QKD_PQC)
        assert env1.header["mode"] == MODE_HYBRID_QKD_PQC
        assert pipeline.decrypt(env1.to_bytes()) == b"buffered-key"

        with pytest.raises(QKDFailClosedError) as excinfo:
            pipeline.encrypt(b"drained", MODE_HYBRID_QKD_PQC)
        assert excinfo.value.reason == "qkd_insufficient_keys"

        env2 = pipeline.encrypt(
            b"drained", MODE_HYBRID_QKD_PQC, qkd_policy=POLICY_GRACEFUL_FAILOVER
        )
        assert env2.header["mode"] == MODE_PQC_ONLY
        assert env2.header["fallback_reason"] == "qkd_insufficient_keys"
        assert pipeline.decrypt(env2.to_bytes()) == b"drained"


# ---------------------------------------------------------------------------
# Determinism and full fault/tamper suite
# ---------------------------------------------------------------------------


def test_fault_and_tamper_suite_all_passed():
    result = run_fault_and_tamper_suite(kem_backend="auto", seed=20261231)
    assert result["summary"]["all_passed"] is True
    assert result["qkd_degradation"]["total"] == 13
    assert result["qkd_degradation"]["passed"] == 13
    assert result["tamper_fail_closed"]["total"] == 38
    assert result["tamper_fail_closed"]["passed"] == 38


def test_fault_and_tamper_suite_deterministic():
    first = run_fault_and_tamper_suite(kem_backend="auto", seed=20261231)
    second = run_fault_and_tamper_suite(kem_backend="auto", seed=20261231)
    assert first["summary"]["all_passed"] is True
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_invariant_checks_deterministic():
    first = run_invariant_checks(
        [256, 1024], seed=20261231, kem_backend="auto"
    )
    second = run_invariant_checks(
        [256, 1024], seed=20261231, kem_backend="auto"
    )
    assert first["all_passed"] is True
    assert first["checks_passed"] == first["checks_total"]
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_kyber_py_backend_roundtrip_if_installed():
    pytest.importorskip("kyber_py")
    kme = SimulatedKME(make_cfg(initial=8))
    with running_server(kme, latency_sleep=False) as srv:
        pipeline = PQCE2EPipeline(
            KME014Client(srv.base_url, timeout=2.0), kem_backend="kyber-py"
        )
        assert pipeline.kem_backend_name == "kyber-py-ml-kem-768"
        payload = deterministic_payload(7, "kyber", 256)
        for mode in (MODE_PQC_ONLY, MODE_HYBRID_QKD_PQC):
            env = pipeline.encrypt(payload, mode)
            assert (
                pipeline.decrypt(env.to_bytes(), expected_mode=mode) == payload
            )


def test_pipeline_errors_are_fail_closed_base_class():
    # Document that all tamper/binding/unavailable errors share PipelineError.
    for exc_type in (
        ContextBindingError,
        DecryptionError,
        EnvelopeFormatError,
        GradeBindingError,
        KeyBindingError,
        QKDFailClosedError,
        QKDUnavailableError,
    ):
        assert issubclass(exc_type, PipelineError)
