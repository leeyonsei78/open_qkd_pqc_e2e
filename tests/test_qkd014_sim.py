"""Regression tests for the ETSI GS QKD 014 KME simulator (M0 scaffold)."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import time
import urllib.error
import urllib.request
import uuid

import pytest

from src.qkd014_sim import (
    KME014Client,
    KME014ClientError,
    KMEConfig,
    SimulatedKME,
    running_server,
)


def make_cfg(**overrides):
    base = dict(
        key_rate_bps=256.0,  # 1 key/s at 256-bit
        max_key_count=16,
        max_key_per_request=8,
        initial_key_count=0,
    )
    base.update(overrides)
    return KMEConfig(**base)


def raw_request(url, method="GET", body=None, headers=None):
    """Minimal raw HTTP helper (used for malformed bodies / wrong methods)."""
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            payload = raw.decode("utf-8", "replace")
        return err.code, payload


# ---------------------------------------------------------------------------
# Standard API: status / enc_keys / dec_keys
# ---------------------------------------------------------------------------


def test_status_fields_and_defaults():
    kme = SimulatedKME(make_cfg(initial_key_count=3))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        status = client.status()
        for field in (
            "source_KME_ID", "target_KME_ID", "master_SAE_ID", "slave_SAE_ID",
            "key_size", "stored_key_count", "max_key_count", "max_key_per_request",
            "max_key_size", "min_key_size", "max_SAE_ID_count",
        ):
            assert field in status
        assert status["master_SAE_ID"] == "MASTER-SAEA"
        assert status["slave_SAE_ID"] == "SLAVE-SAEB"
        assert status["key_size"] == 256
        assert status["stored_key_count"] == 3
        assert status["max_key_count"] == 16
        assert status["max_key_per_request"] == 8
        assert status["max_key_size"] == 1024
        assert status["min_key_size"] == 64
        assert status["max_SAE_ID_count"] == 0
        ext = status["status_extension"]["simulator"]
        assert ext["link_up"] is True
        assert ext["degraded"] is False


def test_enc_keys_post_and_get_roundtrip():
    kme = SimulatedKME(make_cfg(initial_key_count=5))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        r = client.enc_keys(3)
        assert len(r["keys"]) == 3
        ids = [k["key_ID"] for k in r["keys"]]
        assert len(set(ids)) == 3
        for k in r["keys"]:
            uuid.UUID(k["key_ID"])
            assert len(base64.b64decode(k["key"])) == 32
        assert client.status()["stored_key_count"] == 2

        r2 = client.enc_keys_get(number=2)
        assert len(r2["keys"]) == 2
        assert client.status()["stored_key_count"] == 0

        with pytest.raises(KME014ClientError) as ei:
            client.enc_keys(1)
        assert ei.value.status == 503
        assert "insufficient keys" in ei.value.payload["message"]


def test_dec_keys_returns_matching_key_exactly_once():
    kme = SimulatedKME(make_cfg(initial_key_count=2))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        enc = client.enc_keys(2)["keys"]
        dec = client.dec_keys([enc[0]["key_ID"], enc[1]["key_ID"]])
        assert [k["key_ID"] for k in dec["keys"]] == [enc[0]["key_ID"], enc[1]["key_ID"]]
        assert [k["key"] for k in dec["keys"]] == [enc[0]["key"], enc[1]["key"]]

        # Replay of an already-retrieved key is rejected with the spec message.
        with pytest.raises(KME014ClientError) as ei:
            client.dec_keys([enc[0]["key_ID"]])
        assert ei.value.status == 400
        assert ei.value.payload["message"] == "one or more keys specified are not found on KME"

        m = client.metrics()["metrics"]
        assert m["keys_issued"] == 2
        assert m["keys_retrieved"] == 2
        assert m["dec_success"] == 1
        assert m["dec_error_400"] == 1


def test_dec_keys_get_and_atomic_failure():
    kme = SimulatedKME(make_cfg(initial_key_count=2))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        enc = client.enc_keys(2)["keys"]
        # One valid + one unknown ID -> whole request rejected, valid key not consumed.
        with pytest.raises(KME014ClientError) as ei:
            client.dec_keys([enc[0]["key_ID"], "00000000-0000-0000-0000-000000000000"])
        assert ei.value.status == 400
        assert ei.value.payload["message"] == "one or more keys specified are not found on KME"
        assert client.dec_keys_get(enc[0]["key_ID"])["keys"][0]["key"] == enc[0]["key"]
        assert client.dec_keys_get(enc[1]["key_ID"])["keys"][0]["key"] == enc[1]["key"]


# ---------------------------------------------------------------------------
# Key generation rate, buffer depletion, refill, capacity
# ---------------------------------------------------------------------------


def test_rate_governed_generation_depletion_and_refill():
    kme = SimulatedKME(make_cfg(key_rate_bps=256.0, initial_key_count=0))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        assert client.advance(0.5)["generated"] == 0
        assert client.status()["stored_key_count"] == 0
        assert client.advance(0.5)["generated"] == 1  # t=1.0 -> 1 key
        assert client.status()["stored_key_count"] == 1
        assert client.advance(3.0)["generated"] == 3  # t=4.0 -> 3 more
        assert client.status()["stored_key_count"] == 4

        assert len(client.enc_keys(4)["keys"]) == 4
        with pytest.raises(KME014ClientError) as ei:
            client.enc_keys(1)
        assert ei.value.status == 503
        m = client.metrics()["metrics"]
        assert m["enc_error_503_insufficient"] == 1
        assert m["depletion_first_at"] == 4.0
        assert m["depletion_last_at"] == 4.0

        assert client.advance(1.0)["generated"] == 1  # t=5.0 -> refill
        assert len(client.enc_keys(1)["keys"]) == 1


def test_pool_capacity_cap_discards_excess_generation():
    kme = SimulatedKME(make_cfg(key_rate_bps=2560.0, max_key_count=10))
    kme.advance(100.0)  # 1000 keys potential, capacity 10
    state = kme.state()
    assert state["stored_key_count"] == 10
    assert state["metrics"]["keys_generated"] == 10
    kme.advance(5.0)
    state = kme.state()
    assert state["stored_key_count"] == 10
    assert state["metrics"]["keys_generated"] == 10
    assert state["credit_bits"] < 256


def test_core_advance_validation_and_zero():
    kme = SimulatedKME(make_cfg(key_rate_bps=256.0))
    assert kme.advance(0) == 0
    with pytest.raises(ValueError):
        kme.advance(-1)
    with pytest.raises(ValueError):
        kme.advance(float("nan"))


# ---------------------------------------------------------------------------
# Fault injection: link down / KME outage / key loss / pool drop
# ---------------------------------------------------------------------------


def test_link_down_pauses_generation_but_stored_keys_still_deliver():
    kme = SimulatedKME(make_cfg(initial_key_count=2, key_rate_bps=256.0))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        client.fault(link_down=True, duration_s=5.0)
        client.advance(2.0)

        st = client.status()
        assert st["status_extension"]["simulator"]["link_up"] is False
        assert st["status_extension"]["simulator"]["degraded"] is True
        assert st["stored_key_count"] == 2

        # Already buffered keys remain deliverable while the QKD link is down.
        got = client.enc_keys(1)
        dec = client.dec_keys([got["keys"][0]["key_ID"]])
        assert dec["keys"][0]["key"] == got["keys"][0]["key"]

        client.advance(3.0)  # fault expires at t=5.0
        state = client.metrics()
        assert state["link_up"] is True
        assert state["metrics"]["link_down_seconds"] == 5.0
        assert state["metrics"]["link_down_episodes"] == 1
        assert state["metrics"]["keys_generated"] == 2  # no generation during link down

        client.advance(1.0)
        assert client.status()["stored_key_count"] == 2  # 1 left + 1 newly generated


def test_kme_outage_returns_503_everywhere_then_recovers():
    kme = SimulatedKME(make_cfg(initial_key_count=2, key_rate_bps=256.0))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        enc = client.enc_keys(1)["keys"][0]  # pool 2 -> 1
        client.fault(outage=True, duration_s=10.0)
        client.advance(1.0)

        for call in (
            client.status,
            lambda: client.enc_keys(1),
            lambda: client.dec_keys([enc["key_ID"]]),
        ):
            with pytest.raises(KME014ClientError) as ei:
                call()
            assert ei.value.status == 503
            assert "message" in ei.value.payload

        client.advance(9.0)  # total 10 s -> outage expires at t=10.0
        st = client.status()
        assert st["stored_key_count"] == 1  # generation paused during outage
        m = client.metrics()
        assert m["kme_available"] is True
        assert m["metrics"]["outage_seconds"] == 10.0
        assert m["metrics"]["outage_episodes"] == 1
        assert m["metrics"]["status_503"] == 1
        assert m["metrics"]["enc_error_503_outage"] == 1
        assert m["metrics"]["dec_error_503"] == 1

        client.advance(1.0)
        assert len(client.enc_keys(1)["keys"]) == 1
        # Key issued before the outage is still retrievable after recovery.
        assert client.dec_keys([enc["key_ID"]])["keys"][0]["key"] == enc["key"]


def test_key_loss_drop_pool_and_exhaust():
    kme = SimulatedKME(make_cfg(initial_key_count=4))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        enc = client.enc_keys(4)["keys"]

        res = client.fault(key_ids=[enc[0]["key_ID"], enc[1]["key_ID"]])
        assert res["actions"]["key_ids"]["lost_key_IDs"] == [enc[0]["key_ID"], enc[1]["key_ID"]]
        with pytest.raises(KME014ClientError) as ei:
            client.dec_keys([enc[0]["key_ID"]])
        assert ei.value.status == 400
        assert client.dec_keys([enc[2]["key_ID"]])["keys"][0]["key"] == enc[2]["key"]
        assert client.dec_keys([enc[3]["key_ID"]])["keys"][0]["key"] == enc[3]["key"]

        client.advance(4.0)  # 4 new keys buffered
        res = client.fault(drop_pool_fraction=0.5)
        assert res["actions"]["drop_pool_fraction"]["dropped"] == 2
        assert res["state"]["stored_key_count"] == 2
        res = client.fault(exhaust=True)
        assert res["actions"]["exhaust"]["dropped"] == 2
        assert res["state"]["stored_key_count"] == 0

        client.advance(1.0)
        enc3 = client.enc_keys(1)["keys"][0]
        lost = client.fault(lose_issued_fraction=1.0)
        assert lost["actions"]["lose_issued_fraction"]["lost_key_IDs"] == [enc3["key_ID"]]
        with pytest.raises(KME014ClientError) as ei:
            client.dec_keys([enc3["key_ID"]])
        assert ei.value.status == 400


# ---------------------------------------------------------------------------
# Validation, authorization, HTTP hygiene
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("number", [0, -1, 9, 1.5, True, "2"])
def test_enc_keys_invalid_number_returns_400(number):
    kme = SimulatedKME(make_cfg(initial_key_count=4))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        with pytest.raises(KME014ClientError) as ei:
            client.enc_keys(number)  # type: ignore[arg-type]
        assert ei.value.status == 400
        assert "message" in ei.value.payload
        assert client.status()["stored_key_count"] == 4  # pool untouched


def test_enc_keys_invalid_size_and_extensions():
    kme = SimulatedKME(make_cfg(initial_key_count=4))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        for size in (128, 100, 32, 2048, 128.0, True):
            with pytest.raises(KME014ClientError) as ei:
                client.enc_keys(1, size=size)  # type: ignore[arg-type]
            assert ei.value.status == 400

        with pytest.raises(KME014ClientError) as ei:
            client.enc_keys(1, additional_slave_sae_ids=["SLAVE-X"])
        assert ei.value.status == 400  # max_SAE_ID_count=0 -> multicast unsupported

        with pytest.raises(KME014ClientError) as ei:
            client.enc_keys(1, extra_fields={"extension_mandatory": [{"x": 1}]})
        assert ei.value.status == 400
        assert ei.value.payload["message"] == "not all extension_mandatory parameters are supported"

        # extension_optional may be ignored per ETSI GS QKD 014 §6.2
        ok = client.enc_keys(1, extra_fields={"extension_optional": [{"x": 1}]})
        assert len(ok["keys"]) == 1
        assert client.status()["stored_key_count"] == 3


def test_multicast_when_supported_and_limit_enforced():
    kme = SimulatedKME(make_cfg(initial_key_count=4, max_sae_id_count=2))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        r = client.enc_keys(1, additional_slave_sae_ids=["SLAVE-X", "SLAVE-Y"])
        assert len(r["keys"]) == 1
        with pytest.raises(KME014ClientError) as ei:
            client.enc_keys(
                1, additional_slave_sae_ids=["SLAVE-X", "SLAVE-Y", "SLAVE-Z"]
            )
        assert ei.value.status == 400


def test_invalid_json_unknown_sae_ids_and_http_status_codes():
    kme = SimulatedKME(make_cfg(initial_key_count=2))
    with running_server(kme) as srv:
        base = srv.base_url
        code, payload = raw_request(
            f"{base}/api/v1/keys/SLAVE-SAEB/enc_keys",
            method="POST",
            body="{not json",
            headers={"Content-Type": "application/json"},
        )
        assert code == 400 and "message" in payload

        code, _ = raw_request(
            f"{base}/api/v1/keys/SLAVE-SAEB/enc_keys", method="POST", body="[1,2]"
        )
        assert code == 400

        code, _ = raw_request(f"{base}/api/v1/keys/WRONG/status")
        assert code == 401
        code, _ = raw_request(
            f"{base}/api/v1/keys/WRONG/enc_keys", method="POST", body={}
        )
        assert code == 401
        code, _ = raw_request(
            f"{base}/api/v1/keys/WRONG/dec_keys",
            method="POST",
            body={"key_IDs": [{"key_ID": "x"}]},
        )
        assert code == 401

        code, _ = raw_request(
            f"{base}/api/v1/keys/MASTER-SAEA/dec_keys",
            method="POST",
            body={"key_IDs": []},
        )
        assert code == 400
        code, _ = raw_request(f"{base}/api/v1/keys/MASTER-SAEA/dec_keys")
        assert code == 400

        code, _ = raw_request(f"{base}/no/such/path")
        assert code == 404
        code, _ = raw_request(
            f"{base}/api/v1/keys/SLAVE-SAEB/status", method="POST", body={}
        )
        assert code == 405


def test_optional_bearer_token_authorization_and_roles():
    cfg = make_cfg(
        initial_key_count=2,
        auth_tokens={"mtok": "MASTER-SAEA", "stok": "SLAVE-SAEB"},
    )
    kme = SimulatedKME(cfg)
    with running_server(kme) as srv:
        anon = KME014Client(srv.base_url)
        with pytest.raises(KME014ClientError) as ei:
            anon.status()
        assert ei.value.status == 401
        with pytest.raises(KME014ClientError) as ei:
            anon.enc_keys(1)
        assert ei.value.status == 401

        master = KME014Client(srv.base_url, auth_token="mtok")
        slave = KME014Client(srv.base_url, auth_token="stok")
        bad = KME014Client(srv.base_url, auth_token="nope")

        assert master.status()["stored_key_count"] == 2
        assert slave.status()["stored_key_count"] == 2
        with pytest.raises(KME014ClientError) as ei:
            bad.status()
        assert ei.value.status == 401

        enc = master.enc_keys(1)
        with pytest.raises(KME014ClientError) as ei:
            slave.enc_keys(1)  # slave role cannot call enc_keys
        assert ei.value.status == 401
        with pytest.raises(KME014ClientError) as ei:
            master.dec_keys([enc["keys"][0]["key_ID"]])  # master cannot call dec_keys
        assert ei.value.status == 401
        dec = slave.dec_keys([enc["keys"][0]["key_ID"]])
        assert dec["keys"][0]["key"] == enc["keys"][0]["key"]


def test_config_validation_errors():
    with pytest.raises(ValueError):
        KMEConfig(key_size=250).validate()
    with pytest.raises(ValueError):
        KMEConfig(master_sae_id="X", slave_sae_id="X").validate()
    with pytest.raises(ValueError):
        KMEConfig(initial_key_count=2000, max_key_count=10).validate()
    with pytest.raises(ValueError):
        KMEConfig(key_rate_bps=-1).validate()
    with pytest.raises(ValueError):
        KMEConfig(auth_tokens={"t": "OTHER"}).validate()


# ---------------------------------------------------------------------------
# Observability endpoints, pump, concurrency, latency injection
# ---------------------------------------------------------------------------


def test_sim_metrics_and_fault_http_actions():
    kme = SimulatedKME(make_cfg(initial_key_count=0, key_rate_bps=256.0))
    with running_server(kme) as srv:
        client = KME014Client(srv.base_url)
        r = client.fault(advance_s=4.0, key_rate_bps=512.0)
        assert r["actions"]["advance_s"]["generated"] == 4  # 4 s @ 256 bps (before rate change)
        assert r["state"]["key_rate_bps"] == 512.0

        st = client.metrics()
        assert st["stored_key_count"] == 4
        assert st["metrics"]["keys_generated"] == 4
        assert st["metrics"]["enc_availability"] is None

        # 512 bps -> 2 keys/s -> 3 s -> 6 keys (4 + 6 = 10 <= 16 capacity)
        assert client.fault(advance_s=3.0)["actions"]["advance_s"]["generated"] == 6
        assert client.metrics()["stored_key_count"] == 10

        with pytest.raises(KME014ClientError) as ei:
            client.fault(unknown_field=1)
        assert ei.value.status == 400

        code, _ = raw_request(f"{srv.base_url}/_sim/metrics", method="POST", body={})
        assert code == 405
        code, _ = raw_request(f"{srv.base_url}/_sim/fault", method="GET")
        assert code == 405
        code, _ = raw_request(
            f"{srv.base_url}/_sim/advance", method="POST", body={"seconds": -1}
        )
        assert code == 400


def test_auto_refill_pump_generates_in_real_time():
    kme = SimulatedKME(
        make_cfg(key_rate_bps=25600.0, max_key_count=32, initial_key_count=0)
    )
    with running_server(kme, auto_advance=True, tick_s=0.02) as srv:
        client = KME014Client(srv.base_url)
        deadline = time.monotonic() + 2.0
        count = 0
        while time.monotonic() < deadline:
            count = client.status()["stored_key_count"]
            if count > 0:
                break
            time.sleep(0.02)
        assert count > 0
        assert client.metrics()["sim_time_s"] > 0


def test_concurrent_enc_keys_no_double_issue():
    kme = SimulatedKME(
        make_cfg(initial_key_count=5, max_key_count=8, max_key_per_request=4)
    )
    with running_server(kme) as srv:
        def grab(_):
            client = KME014Client(srv.base_url)
            try:
                keys = client.enc_keys(1)["keys"]
                return ("ok", keys[0]["key_ID"])
            except KME014ClientError as err:
                return ("err", err.status)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(grab, range(10)))

        oks = [r for r in results if r[0] == "ok"]
        errs = [r for r in results if r[0] == "err"]
        assert len(oks) == 5
        assert len({r[1] for r in oks}) == 5
        assert [r[1] for r in errs] == [503] * 5

        m = KME014Client(srv.base_url).metrics()["metrics"]
        assert m["enc_success"] == 5
        assert m["enc_error_503_insufficient"] == 5
        assert m["keys_issued"] == 5


def test_latency_injection_can_be_disabled():
    kme = SimulatedKME(make_cfg(initial_key_count=1, latency_ms=400.0))
    with running_server(kme) as srv:
        t0 = time.perf_counter()
        KME014Client(srv.base_url).status()
        assert time.perf_counter() - t0 >= 0.30

    kme2 = SimulatedKME(make_cfg(initial_key_count=1, latency_ms=400.0))
    with running_server(kme2, latency_sleep=False) as srv2:
        t0 = time.perf_counter()
        KME014Client(srv2.base_url).status()
        assert time.perf_counter() - t0 < 0.30
