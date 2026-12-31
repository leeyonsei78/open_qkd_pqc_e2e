# M1 Benchmark Report — `open_qkd_pqc_e2e`

> **Scope (honest):** M1 measures a single-host, CPU-only software pipeline. The QKD KME is the ETSI GS QKD 014 v1.1.1 simulator (`src/qkd014_sim.py`, localhost HTTP/JSON) with simulated per-request RTT sleep; it is **not** physical QKD hardware or an optical link. ML-KEM-768 is a software backend, AES-256-GCM/HKDF-SHA-256 are software via `cryptography`, and QRNG is modelled by OS CSPRNG. No HSM, production KMS, WAN, or hardware acceleration is measured. Wall-clock latencies are exploratory M1 data, not the M3 sealed 10-seed experiment.

## Provenance

| Field | Value |
| --- | --- |
| `profile` | full |
| `seed` | 20261231 |
| `git_commit` | 5b6fffdd406fb1d0241b3d7b8af48038950a95fe |
| `git_branch` | exp/m1-qkd-pqc-bench |
| `git_dirty_tracked` | False |
| `started_kst` | 2026-12-31T14:38:43+09:00 |
| `finished_kst` | 2026-12-31T14:40:47+09:00 |
| `python` | 3.13.4 |
| `platform` | Windows-11-10.0.26300-SP0 |
| `cpu_count` | 16 |
| `kem_backend` | cryptography-ml-kem-768 |
| `cryptography_version` | 51.0.1 |
| `kyber_py_version` | 1.2.0 |

Artifact checksum: `m1_deterministic.json` SHA-256 = `07af1732b2e4a944bf9594430c979f79f430c4853e420960482d80bf96f5d2bc`

## Configuration

- Profile: `full`; seed: `20261231`; repeats per cell: `50`
- Payload sizes (bytes): `256`, `1024`, `16384`, `65536`, `1048576`
- Modes: `classic_rsa_aes`, `pqc_only`, `qkd014_only`, `hybrid_qkd_pqc`
- QKD simulated REST latency per standard request (ms): `0`, `1`, `5`, `20`, `50`
- Fixed binding parameters: grade=`G1`, context=`open_qkd_pqc_e2e/m1/bench`
- QKD latency semantics: each standard ETSI 014 request (`enc_keys` or `dec_keys`) sleeps `qkd_rtt_ms` server-side; each QKD-bearing envelope performs 2 requests, so its simulated REST delay is `2 x qkd_rtt_ms`. Non-QKD modes do not use QKD and are reported once with `qkd_rtt_ms = n/a`.

## 1. End-to-end latency and throughput

E2E = envelope encryption + serialization + decryption/authentication of one payload on the same host (wall-clock). Throughput is computed from the sum of E2E times in each cell; MiB = 1,048,576 bytes. Quantiles use linear interpolation (R type 7 / NumPy default).

| Mode | Payload (B) | QKD RTT/call (ms) | n | E2E median (ms) | IQR (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Throughput (MiB/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `classic_rsa_aes` | 256 | n/a | 50 | 0.544 | 0.013 | 0.607 | 0.903 | 1,773.85 | 0.433 |
| `classic_rsa_aes` | 1,024 | n/a | 50 | 0.542 | 0.013 | 0.720 | 0.849 | 1,758.66 | 1.717 |
| `classic_rsa_aes` | 16,384 | n/a | 50 | 0.553 | 0.009 | 0.599 | 0.714 | 1,784.33 | 27.880 |
| `classic_rsa_aes` | 65,536 | n/a | 50 | 0.576 | 0.009 | 0.661 | 0.876 | 1,690.67 | 105.667 |
| `classic_rsa_aes` | 1,048,576 | n/a | 50 | 1.842 | 0.133 | 2.019 | 2.311 | 541.02 | 541.020 |
| `pqc_only` | 256 | n/a | 50 | 0.158 | 0.002 | 0.168 | 0.210 | 6,225.49 | 1.520 |
| `pqc_only` | 1,024 | n/a | 50 | 0.159 | 0.002 | 0.183 | 0.196 | 6,172.08 | 6.027 |
| `pqc_only` | 16,384 | n/a | 50 | 0.169 | 0.003 | 0.180 | 0.232 | 5,774.87 | 90.232 |
| `pqc_only` | 65,536 | n/a | 50 | 0.192 | 0.003 | 0.216 | 0.218 | 5,118.18 | 319.886 |
| `pqc_only` | 1,048,576 | n/a | 50 | 1.383 | 0.051 | 1.456 | 1.462 | 719.40 | 719.399 |
| `qkd014_only` | 256 | 0 | 50 | 2.017 | 0.472 | 17.974 | 28.242 | 200.41 | 0.049 |
| `qkd014_only` | 256 | 1 | 50 | 5.598 | 0.784 | 19.833 | 31.058 | 137.13 | 0.033 |
| `qkd014_only` | 256 | 5 | 50 | 18.887 | 23.406 | 55.111 | 60.460 | 39.66 | 0.010 |
| `qkd014_only` | 256 | 20 | 50 | 62.851 | 22.732 | 92.386 | 93.504 | 15.35 | 0.004 |
| `qkd014_only` | 256 | 50 | 50 | 128.368 | 11.777 | 153.423 | 153.972 | 7.95 | 0.002 |
| `qkd014_only` | 1,024 | 0 | 50 | 2.151 | 0.621 | 17.448 | 39.539 | 162.29 | 0.158 |
| `qkd014_only` | 1,024 | 1 | 50 | 5.949 | 10.679 | 34.842 | 40.395 | 86.39 | 0.084 |
| `qkd014_only` | 1,024 | 5 | 50 | 14.893 | 22.334 | 54.079 | 62.066 | 39.73 | 0.039 |
| `qkd014_only` | 1,024 | 20 | 50 | 63.229 | 21.511 | 91.734 | 92.331 | 16.29 | 0.016 |
| `qkd014_only` | 1,024 | 50 | 50 | 125.048 | 13.321 | 152.365 | 153.254 | 7.91 | 0.008 |
| `qkd014_only` | 16,384 | 0 | 50 | 2.052 | 0.418 | 17.752 | 24.849 | 229.57 | 3.587 |
| `qkd014_only` | 16,384 | 1 | 50 | 5.669 | 10.985 | 30.467 | 31.827 | 91.44 | 1.429 |
| `qkd014_only` | 16,384 | 5 | 50 | 30.345 | 24.702 | 62.253 | 62.758 | 32.39 | 0.506 |
| `qkd014_only` | 16,384 | 20 | 50 | 65.293 | 23.329 | 92.314 | 93.083 | 14.81 | 0.231 |
| `qkd014_only` | 16,384 | 50 | 50 | 127.669 | 11.106 | 153.083 | 153.766 | 7.90 | 0.123 |
| `qkd014_only` | 65,536 | 0 | 50 | 2.215 | 0.487 | 23.201 | 29.920 | 211.37 | 13.211 |
| `qkd014_only` | 65,536 | 1 | 50 | 5.742 | 16.087 | 30.687 | 37.615 | 74.27 | 4.642 |
| `qkd014_only` | 65,536 | 5 | 50 | 30.300 | 23.771 | 54.146 | 58.165 | 34.98 | 2.186 |
| `qkd014_only` | 65,536 | 20 | 50 | 65.537 | 22.837 | 92.203 | 93.017 | 14.30 | 0.894 |
| `qkd014_only` | 65,536 | 50 | 50 | 124.825 | 19.617 | 147.212 | 154.947 | 8.11 | 0.507 |
| `qkd014_only` | 1,048,576 | 0 | 50 | 4.089 | 19.533 | 31.631 | 36.566 | 81.83 | 81.828 |
| `qkd014_only` | 1,048,576 | 1 | 50 | 23.580 | 22.827 | 39.864 | 41.506 | 46.27 | 46.268 |
| `qkd014_only` | 1,048,576 | 5 | 50 | 39.365 | 43.713 | 64.629 | 65.032 | 24.82 | 24.816 |
| `qkd014_only` | 1,048,576 | 20 | 50 | 69.386 | 20.854 | 95.427 | 96.389 | 14.12 | 14.117 |
| `qkd014_only` | 1,048,576 | 50 | 50 | 129.277 | 21.793 | 153.726 | 154.391 | 7.57 | 7.574 |
| `hybrid_qkd_pqc` | 256 | 0 | 50 | 2.314 | 0.472 | 21.164 | 28.183 | 188.01 | 0.046 |
| `hybrid_qkd_pqc` | 256 | 1 | 50 | 5.533 | 0.733 | 30.830 | 33.456 | 106.07 | 0.026 |
| `hybrid_qkd_pqc` | 256 | 5 | 50 | 14.832 | 23.292 | 55.472 | 61.123 | 39.79 | 0.010 |
| `hybrid_qkd_pqc` | 256 | 20 | 50 | 61.674 | 22.917 | 88.548 | 91.675 | 16.31 | 0.004 |
| `hybrid_qkd_pqc` | 256 | 50 | 50 | 128.125 | 13.682 | 152.556 | 154.102 | 7.98 | 0.002 |
| `hybrid_qkd_pqc` | 1,024 | 0 | 50 | 2.363 | 8.489 | 24.026 | 32.017 | 146.39 | 0.143 |
| `hybrid_qkd_pqc` | 1,024 | 1 | 50 | 6.182 | 13.367 | 31.307 | 33.435 | 76.47 | 0.075 |
| `hybrid_qkd_pqc` | 1,024 | 5 | 50 | 32.186 | 40.263 | 64.149 | 64.831 | 27.81 | 0.027 |
| `hybrid_qkd_pqc` | 1,024 | 20 | 50 | 58.483 | 21.023 | 91.765 | 92.806 | 17.07 | 0.017 |
| `hybrid_qkd_pqc` | 1,024 | 50 | 50 | 128.480 | 12.981 | 153.550 | 155.436 | 7.95 | 0.008 |
| `hybrid_qkd_pqc` | 16,384 | 0 | 50 | 2.471 | 13.446 | 28.122 | 36.180 | 115.53 | 1.805 |
| `hybrid_qkd_pqc` | 16,384 | 1 | 50 | 5.743 | 13.536 | 28.398 | 37.211 | 86.61 | 1.353 |
| `hybrid_qkd_pqc` | 16,384 | 5 | 50 | 31.222 | 34.173 | 63.808 | 64.399 | 29.01 | 0.453 |
| `hybrid_qkd_pqc` | 16,384 | 20 | 50 | 61.606 | 19.724 | 91.798 | 92.452 | 15.87 | 0.248 |
| `hybrid_qkd_pqc` | 16,384 | 50 | 50 | 123.997 | 14.009 | 153.434 | 153.623 | 7.89 | 0.123 |
| `hybrid_qkd_pqc` | 65,536 | 0 | 50 | 2.413 | 8.244 | 26.261 | 30.183 | 139.37 | 8.711 |
| `hybrid_qkd_pqc` | 65,536 | 1 | 50 | 5.334 | 0.911 | 29.978 | 37.092 | 109.71 | 6.857 |
| `hybrid_qkd_pqc` | 65,536 | 5 | 50 | 33.128 | 38.170 | 64.121 | 64.727 | 27.43 | 1.714 |
| `hybrid_qkd_pqc` | 65,536 | 20 | 50 | 62.544 | 21.794 | 85.094 | 92.151 | 16.27 | 1.017 |
| `hybrid_qkd_pqc` | 65,536 | 50 | 50 | 123.284 | 12.281 | 143.099 | 149.459 | 8.11 | 0.507 |
| `hybrid_qkd_pqc` | 1,048,576 | 0 | 50 | 3.554 | 0.524 | 18.861 | 28.313 | 173.52 | 173.518 |
| `hybrid_qkd_pqc` | 1,048,576 | 1 | 50 | 7.847 | 22.827 | 37.764 | 40.475 | 59.13 | 59.130 |
| `hybrid_qkd_pqc` | 1,048,576 | 5 | 50 | 39.815 | 32.184 | 64.568 | 65.348 | 22.96 | 22.960 |
| `hybrid_qkd_pqc` | 1,048,576 | 20 | 50 | 75.054 | 26.036 | 96.170 | 96.469 | 13.10 | 13.096 |
| `hybrid_qkd_pqc` | 1,048,576 | 50 | 50 | 128.829 | 26.858 | 153.682 | 154.489 | 7.62 | 7.622 |

## 2. Envelope byte overhead and accounting

All numbers are exact serialized bytes of the version-1 binary envelope. `Frame+nonce+tag` = 22 framing bytes + 12 payload nonce + 16 GCM tag = 50 bytes. Overhead = header + KEM ciphertext + wrapped DEK + wrap nonce + 50. The invariant suite verifies that the components sum exactly to the envelope length.

| Mode | Payload (B) | Envelope (B) | Overhead (B) | Overhead (%) | Header (B) | KEM ct (B) | Wrapped DEK (B) | Wrap nonce (B) | Frame+nonce+tag (B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `classic_rsa_aes` | 256 | 760 | 504 | 196.875 | 198 | 0 | 256 | 0 | 50 |
| `classic_rsa_aes` | 1,024 | 1,528 | 504 | 49.219 | 198 | 0 | 256 | 0 | 50 |
| `classic_rsa_aes` | 16,384 | 16,888 | 504 | 3.076 | 198 | 0 | 256 | 0 | 50 |
| `classic_rsa_aes` | 65,536 | 66,040 | 504 | 0.769 | 198 | 0 | 256 | 0 | 50 |
| `classic_rsa_aes` | 1,048,576 | 1,049,080 | 504 | 0.048 | 198 | 0 | 256 | 0 | 50 |
| `pqc_only` | 256 | 1,643 | 1,387 | 541.797 | 189 | 1,088 | 48 | 12 | 50 |
| `pqc_only` | 1,024 | 2,411 | 1,387 | 135.449 | 189 | 1,088 | 48 | 12 | 50 |
| `pqc_only` | 16,384 | 17,771 | 1,387 | 8.466 | 189 | 1,088 | 48 | 12 | 50 |
| `pqc_only` | 65,536 | 66,923 | 1,387 | 2.116 | 189 | 1,088 | 48 | 12 | 50 |
| `pqc_only` | 1,048,576 | 1,049,963 | 1,387 | 0.132 | 189 | 1,088 | 48 | 12 | 50 |
| `qkd014_only` | 256 | 603 | 347 | 135.547 | 237 | 0 | 48 | 12 | 50 |
| `qkd014_only` | 1,024 | 1,371 | 347 | 33.887 | 237 | 0 | 48 | 12 | 50 |
| `qkd014_only` | 16,384 | 16,731 | 347 | 2.118 | 237 | 0 | 48 | 12 | 50 |
| `qkd014_only` | 65,536 | 65,883 | 347 | 0.529 | 237 | 0 | 48 | 12 | 50 |
| `qkd014_only` | 1,048,576 | 1,048,923 | 347 | 0.033 | 237 | 0 | 48 | 12 | 50 |
| `hybrid_qkd_pqc` | 256 | 1,705 | 1,449 | 566.016 | 251 | 1,088 | 48 | 12 | 50 |
| `hybrid_qkd_pqc` | 1,024 | 2,473 | 1,449 | 141.504 | 251 | 1,088 | 48 | 12 | 50 |
| `hybrid_qkd_pqc` | 16,384 | 17,833 | 1,449 | 8.844 | 251 | 1,088 | 48 | 12 | 50 |
| `hybrid_qkd_pqc` | 65,536 | 66,985 | 1,449 | 2.211 | 251 | 1,088 | 48 | 12 | 50 |
| `hybrid_qkd_pqc` | 1,048,576 | 1,050,025 | 1,449 | 0.138 | 251 | 1,088 | 48 | 12 | 50 |

## 3. QKD key pool consumption and exhaustion behaviour

Plan: each latency level gets a fresh KME server with `564` initial keys (capacity `1,024`), `500` QKD envelopes, and expected remaining `64` keys. Each QKD envelope consumes 1 key via `enc_keys` and retrieves 1 key via `dec_keys`; the normal matrix is therefore sized so exhaustion is not expected (exhaustion is tested separately below).

| QKD RTT/call (ms) | Mode | Operations | Keys issued (delta) | Keys retrieved (delta) | enc_keys 503 insufficient (delta) | Server pool remaining after mode | Exhausted | Keys consumed/op |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| 0 | `qkd014_only` | 250 | 250 | 250 | 0 | 314 | no | 1.000 |
| 0 | `hybrid_qkd_pqc` | 250 | 250 | 250 | 0 | 64 | no | 1.000 |
| 1 | `qkd014_only` | 250 | 250 | 250 | 0 | 314 | no | 1.000 |
| 1 | `hybrid_qkd_pqc` | 250 | 250 | 250 | 0 | 64 | no | 1.000 |
| 5 | `qkd014_only` | 250 | 250 | 250 | 0 | 314 | no | 1.000 |
| 5 | `hybrid_qkd_pqc` | 250 | 250 | 250 | 0 | 64 | no | 1.000 |
| 20 | `qkd014_only` | 250 | 250 | 250 | 0 | 314 | no | 1.000 |
| 20 | `hybrid_qkd_pqc` | 250 | 250 | 250 | 0 | 64 | no | 1.000 |
| 50 | `qkd014_only` | 250 | 250 | 250 | 0 | 314 | no | 1.000 |
| 50 | `hybrid_qkd_pqc` | 250 | 250 | 250 | 0 | 64 | no | 1.000 |

### 3.1 Fault / degradation scenarios

Fault/degradation checks: **13/13** passed. `fail_closed` raises `QKDFailClosedError` without producing an envelope; `graceful_failover` permits only `hybrid_qkd_pqc` to degrade to `pqc_only` with authenticated fallback metadata, while `qkd014_only` still fails closed because it has no PQC share.

| Scenario | Mode | Policy | Expected | Observed | Reason | Result |
| --- | --- | --- | --- | --- | --- | --- |
| qkd_key_exhaustion | `hybrid_qkd_pqc` | `fail_closed` | `fail_closed` | `fail_closed` | `qkd_insufficient_keys` | PASS |
| qkd_key_exhaustion | `hybrid_qkd_pqc` | `graceful_failover` | `fallback_pqc_only` | `fallback_pqc_only` | `qkd_insufficient_keys` | PASS |
| qkd_key_exhaustion | `qkd014_only` | `fail_closed` | `fail_closed` | `fail_closed` | `qkd_insufficient_keys` | PASS |
| qkd_key_exhaustion | `qkd014_only` | `graceful_failover` | `fail_closed_no_fallback` | `fail_closed_no_fallback` | `qkd_insufficient_keys` | PASS |
| kme_outage | `hybrid_qkd_pqc` | `graceful_failover` | `fallback_pqc_only` | `fallback_pqc_only` | `qkd_kme_outage` | PASS |
| kme_outage | `hybrid_qkd_pqc` | `fail_closed` | `fail_closed` | `fail_closed` | `qkd_kme_outage` | PASS |
| kme_outage | `qkd014_only` | `fail_closed` | `fail_closed` | `fail_closed` | `qkd_kme_outage` | PASS |
| kme_outage | `qkd014_only` | `graceful_failover` | `fail_closed_no_fallback` | `fail_closed_no_fallback` | `qkd_kme_outage` | PASS |
| kme_outage | `pqc_only` | `fail_closed` | `success_pqc_unaffected` | `success_pqc_unaffected` | `qkd_independent` | PASS |
| kme_outage | `classic_rsa_aes` | `fail_closed` | `success_classic_unaffected` | `success_classic_unaffected` | `qkd_independent` | PASS |
| kme_outage_recovery | `hybrid_qkd_pqc` | `fail_closed` | `success_qkd` | `success_qkd` | `qkd_ok` | PASS |
| link_down_buffer_drain | `hybrid_qkd_pqc` | `fail_closed` | `success_then_fail_closed` | `success_then_fail_closed` | `qkd_insufficient_keys` | PASS |
| link_down_buffer_drain | `hybrid_qkd_pqc` | `graceful_failover` | `success_then_fallback_pqc_only` | `success_then_fallback_pqc_only` | `qkd_insufficient_keys` | PASS |

### 3.2 Tamper / binding fail-closed verification

Tamper checks: **38/38** passed (every tampered or mismatched envelope must raise a `PipelineError`, never return plaintext).

| Mode | Tamper case | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| `classic_rsa_aes` | `corrupted_payload_ciphertext` | `fail_closed` | `DecryptionError` | PASS |
| `classic_rsa_aes` | `corrupted_wrapped_key` | `fail_closed` | `DecryptionError` | PASS |
| `classic_rsa_aes` | `truncated_envelope` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `classic_rsa_aes` | `trailing_bytes` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `classic_rsa_aes` | `expected_context_mismatch` | `fail_closed` | `ContextBindingError` | PASS |
| `classic_rsa_aes` | `expected_key_id_mismatch` | `fail_closed` | `KeyBindingError` | PASS |
| `classic_rsa_aes` | `tampered_header_context` | `fail_closed` | `DecryptionError` | PASS |
| `classic_rsa_aes` | `tampered_header_grade` | `fail_closed` | `DecryptionError` | PASS |
| `pqc_only` | `corrupted_payload_ciphertext` | `fail_closed` | `DecryptionError` | PASS |
| `pqc_only` | `corrupted_wrapped_key` | `fail_closed` | `DecryptionError` | PASS |
| `pqc_only` | `truncated_envelope` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `pqc_only` | `trailing_bytes` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `pqc_only` | `expected_context_mismatch` | `fail_closed` | `ContextBindingError` | PASS |
| `pqc_only` | `expected_key_id_mismatch` | `fail_closed` | `KeyBindingError` | PASS |
| `pqc_only` | `tampered_header_context` | `fail_closed` | `DecryptionError` | PASS |
| `pqc_only` | `tampered_header_grade` | `fail_closed` | `DecryptionError` | PASS |
| `pqc_only` | `tampered_kem_ciphertext` | `fail_closed` | `DecryptionError` | PASS |
| `qkd014_only` | `corrupted_payload_ciphertext` | `fail_closed` | `DecryptionError` | PASS |
| `qkd014_only` | `corrupted_wrapped_key` | `fail_closed` | `DecryptionError` | PASS |
| `qkd014_only` | `truncated_envelope` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `qkd014_only` | `trailing_bytes` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `qkd014_only` | `expected_context_mismatch` | `fail_closed` | `ContextBindingError` | PASS |
| `qkd014_only` | `expected_key_id_mismatch` | `fail_closed` | `KeyBindingError` | PASS |
| `qkd014_only` | `tampered_header_context` | `fail_closed` | `DecryptionError` | PASS |
| `qkd014_only` | `tampered_header_grade` | `fail_closed` | `DecryptionError` | PASS |
| `qkd014_only` | `wrong_key_id_unknown` | `fail_closed` | `QKDUnavailableError` | PASS |
| `qkd014_only` | `swapped_key_id_valid` | `fail_closed` | `DecryptionError` | PASS |
| `hybrid_qkd_pqc` | `corrupted_payload_ciphertext` | `fail_closed` | `DecryptionError` | PASS |
| `hybrid_qkd_pqc` | `corrupted_wrapped_key` | `fail_closed` | `DecryptionError` | PASS |
| `hybrid_qkd_pqc` | `truncated_envelope` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `hybrid_qkd_pqc` | `trailing_bytes` | `fail_closed` | `EnvelopeFormatError` | PASS |
| `hybrid_qkd_pqc` | `expected_context_mismatch` | `fail_closed` | `ContextBindingError` | PASS |
| `hybrid_qkd_pqc` | `expected_key_id_mismatch` | `fail_closed` | `KeyBindingError` | PASS |
| `hybrid_qkd_pqc` | `tampered_header_context` | `fail_closed` | `DecryptionError` | PASS |
| `hybrid_qkd_pqc` | `tampered_header_grade` | `fail_closed` | `DecryptionError` | PASS |
| `hybrid_qkd_pqc` | `tampered_kem_ciphertext` | `fail_closed` | `DecryptionError` | PASS |
| `hybrid_qkd_pqc` | `wrong_key_id_unknown` | `fail_closed` | `QKDUnavailableError` | PASS |
| `hybrid_qkd_pqc` | `swapped_key_id_valid` | `fail_closed` | `DecryptionError` | PASS |

### 3.3 Deterministic byte-level invariants

Invariant checks: **80/80** passed. Each row checks round-trip equality (`decrypted == plaintext`), exact envelope size accounting, `key_ID` binding, and KDF context binding.

| Mode | Payload (B) | Round-trip | Size accounting | key_ID binding | KDF context binding | Payload SHA-256 |
| --- | ---: | --- | --- | --- | --- | --- |
| `classic_rsa_aes` | 256 | PASS | PASS | PASS | PASS | `6664cd79f5969da6c71269b6073b291c7029593a3ff70e58abd8fe7bd38af48b` |
| `classic_rsa_aes` | 1,024 | PASS | PASS | PASS | PASS | `77ac5c3aed26deef5d6b8c1cd70e33e101d4262b2719668d0e213a4a4496a654` |
| `classic_rsa_aes` | 16,384 | PASS | PASS | PASS | PASS | `e8cf3ae0ef3af1f2303a36acca0e305ed2b5b7d434b7ad10548bf52fdf10dd7f` |
| `classic_rsa_aes` | 65,536 | PASS | PASS | PASS | PASS | `50eb8acd85ea1ddf16dd24588ee28d082f9a50e2e7b01b06aa40706905757bc1` |
| `classic_rsa_aes` | 1,048,576 | PASS | PASS | PASS | PASS | `85ea4b0119e27de9159738c5d0b98ba3fcd87740422db2f5c1585c27eb6efba1` |
| `pqc_only` | 256 | PASS | PASS | PASS | PASS | `6664cd79f5969da6c71269b6073b291c7029593a3ff70e58abd8fe7bd38af48b` |
| `pqc_only` | 1,024 | PASS | PASS | PASS | PASS | `77ac5c3aed26deef5d6b8c1cd70e33e101d4262b2719668d0e213a4a4496a654` |
| `pqc_only` | 16,384 | PASS | PASS | PASS | PASS | `e8cf3ae0ef3af1f2303a36acca0e305ed2b5b7d434b7ad10548bf52fdf10dd7f` |
| `pqc_only` | 65,536 | PASS | PASS | PASS | PASS | `50eb8acd85ea1ddf16dd24588ee28d082f9a50e2e7b01b06aa40706905757bc1` |
| `pqc_only` | 1,048,576 | PASS | PASS | PASS | PASS | `85ea4b0119e27de9159738c5d0b98ba3fcd87740422db2f5c1585c27eb6efba1` |
| `qkd014_only` | 256 | PASS | PASS | PASS | PASS | `6664cd79f5969da6c71269b6073b291c7029593a3ff70e58abd8fe7bd38af48b` |
| `qkd014_only` | 1,024 | PASS | PASS | PASS | PASS | `77ac5c3aed26deef5d6b8c1cd70e33e101d4262b2719668d0e213a4a4496a654` |
| `qkd014_only` | 16,384 | PASS | PASS | PASS | PASS | `e8cf3ae0ef3af1f2303a36acca0e305ed2b5b7d434b7ad10548bf52fdf10dd7f` |
| `qkd014_only` | 65,536 | PASS | PASS | PASS | PASS | `50eb8acd85ea1ddf16dd24588ee28d082f9a50e2e7b01b06aa40706905757bc1` |
| `qkd014_only` | 1,048,576 | PASS | PASS | PASS | PASS | `85ea4b0119e27de9159738c5d0b98ba3fcd87740422db2f5c1585c27eb6efba1` |
| `hybrid_qkd_pqc` | 256 | PASS | PASS | PASS | PASS | `6664cd79f5969da6c71269b6073b291c7029593a3ff70e58abd8fe7bd38af48b` |
| `hybrid_qkd_pqc` | 1,024 | PASS | PASS | PASS | PASS | `77ac5c3aed26deef5d6b8c1cd70e33e101d4262b2719668d0e213a4a4496a654` |
| `hybrid_qkd_pqc` | 16,384 | PASS | PASS | PASS | PASS | `e8cf3ae0ef3af1f2303a36acca0e305ed2b5b7d434b7ad10548bf52fdf10dd7f` |
| `hybrid_qkd_pqc` | 65,536 | PASS | PASS | PASS | PASS | `50eb8acd85ea1ddf16dd24588ee28d082f9a50e2e7b01b06aa40706905757bc1` |
| `hybrid_qkd_pqc` | 1,048,576 | PASS | PASS | PASS | PASS | `85ea4b0119e27de9159738c5d0b98ba3fcd87740422db2f5c1585c27eb6efba1` |

## Notes for paper / commercialization use

- These are M1 exploratory single-host measurements; preserve `m1_raw.json` and `m1_deterministic.json` together with `SHA256SUMS_m1.txt` when citing numbers.
- Latency includes Python, cryptography and localhost HTTP/JSON server thread overhead plus the injected QKD REST sleep; it is not a WAN or QKD-hardware latency claim.
- The hybrid combiner is `HKDF-SHA-256(salt=SHA-256(kem_ciphertext), ikm=QKD_key XOR ML-KEM_shared_secret, info=canonical JSON binding mode/key_ID/grade/context)`. Both shares are required to unwrap the envelope DEK; a formal security proof is out of scope for M1.
- No key material is written to any M1 artifact; outputs contain only counts, byte sizes, timings, digests and deterministic check outcomes.
