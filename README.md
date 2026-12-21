# open_qkd_pqc_e2e

**Cross-Layer Key Policy Coupling for Hybrid QKD–PQC Tunnels and KMS Storage: Grade-Aware Degradation and QKD Pool Scheduling**

QKD(ETSI GS QKD 014) + PQC 하이브리드 전송 터널이 QKD 키 고갈·장애로 열화될 때, 그 상태를 저장 계층(KMS/HSM 키 수명주기)까지 실시간으로 결합(Cross-Layer Key Policy Coupling)하고, HNDL 민감도·데이터 등급에 따라 희소한 QKD 키 풀을 예약·배분(Grade-Aware Degradation & Pool Scheduling)하는 시스템의 **재현 가능한 0원 로컬 실험 저장소**입니다.

> **상태: M0 스캐폴드 (2026-12-21)** — 연구 설계서(`DESIGN.md`)와 ETSI GS QKD 014 KME 시뮬레이터(`src/qkd014_sim.py`), 회귀 테스트(`tests/test_qkd014_sim.py`, **25 passed**)가 준비됐습니다.
> 저자: 이종재 (단독 저자, `Independent Researcher`) · 타깃: 구독형($0) SCIE Q2~Q3
> **COSE(`qmigrate_poc`, `COSE-D-26-08410`)와 완전 분리:** 저장 계층(DB·HSM) 내부의 Dual-Read/Dual-Write 전환 논문과 실험 데이터·코드·수치를 **일절 재사용하지 않습니다.** 본 저장소는 전송↔저장 교차 계층과 QKD+PQC 하이브리드 터널, 등급별 QKD 풀 스케줄링만 다룹니다.

---

## 1. 연구 요약 (자세한 내용은 [`DESIGN.md`](DESIGN.md))

- **계기:** 2026-12-21 엑스게이트의 ETSI GS QKD 014 기반 QKD+PQC+QRNG 하이브리드 Layer 3 IPsec VPN(QENC) 실증(`TTA-26-04142`). (산업 사실 인용이며 본 논문의 실측이 아님)
- **선행 공백:**
  - `arXiv:2609.01121` (*Sentinel-Based Failover for QKD-Augmented IPsec Tunnels*) — VPN 터널 내부 패킷 가용성만.
  - `arXiv:2604.05599` (*PQC-Enhanced QKD Networks: A Layered Approach*) — QKD 상실 시 fail-safe 중단.
  - `arXiv:2610.19039` — Open Problems **O7(운영·가용성 증거·보고 메트릭 부재)**, **O8(데이터 수명별 QKD hedge 가치)**.
- **두 기여 축:**
  1. **Cross-Layer Key Policy Coupling (G1):** `HEALTHY → LINK_DEGRADED → DEGRADED_PQC_ONLY → RESERVED_SATURATED → HELD_QUARANTINE → RECOVERING` 상태를 이벤트 기반으로 KMS/SoftHSM2 키 작업에 전파하여 **보안등급 태그 + CBOM(key_ID) 연동 감사 로그 + 고기밀 작업 격리/보류**.
  2. **Grade-Aware Degradation & QKD Pool Scheduling (G2):** QKD 풀 고갈 시 G0(일반)은 PQC 폴백, G2(HNDL-critical, 장기 보존·키 백업)는 QKD 예약 풀 우선 할당 또는 보류/격리 → G2 QKD 커버리지 유지 시간·time-to-critical-starvation·가용성/지연 트레이드오프 실측.
- **RQ1–RQ4 / 가설 / 실험 E1–E4 / Overlap 경계표 / 타깃 저널:** [`DESIGN.md`](DESIGN.md) §3, §5, §6, §7.

---

## 2. 디렉터리 구조

```
open_qkd_pqc_e2e/
├── DESIGN.md                 # 연구 설계서·논문 뼈대 (RQ, 가설, 아키텍처, E1–E4, Overlap 표, 저널)
├── README.md                 # 이 문서: 실행법 · API · 다음 단계
├── requirements.txt          # pytest(+ M1용 cryptography)
├── pytest.ini
├── .gitignore
├── src/
│   ├── __init__.py
│   └── qkd014_sim.py         # ETSI GS QKD 014 v1.1.1 KME 시뮬레이터 + stdlib 클라이언트 + CLI
└── tests/
    └── test_qkd014_sim.py    # pytest 25 passed
```

M1–M2에서 추가 예정: `src/hybrid_broker.py`(ML-KEM-768 + HKDF-SHA-256 + QKD 결합), `src/tunnel_model.py`, `src/policy_broker.py`(상태 머신·이벤트/폴링·P0–P3 스케줄러·해시 체인 감사), `src/kms_sync.py`(SQLite + 선택 SoftHSM2), `src/workload.py`, `src/run_experiment.py`, `paper/artifacts/`.

---

## 3. Windows 11 빠른 시작 (집 PC OpenCode)

```powershell
# 1) 저장소 (사용자가 GitHub에서 빈 저장소 leeyonsei78/open_qkd_pqc_e2e 를 만든 뒤)
cd C:\work
git clone https://github.com/leeyonsei78/open_qkd_pqc_e2e.git
cd open_qkd_pqc_e2e

# 2) 가상환경 (집 PC Python 3.13 기준)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -r requirements.txt

# 3) 테스트 (시뮬레이터는 표준 라이브러리만 사용하므로 pytest만 있으면 됨)
python -m pytest -q
# => 25 passed

# 4) KME 시뮬레이터 실행 (기본 127.0.0.1:8541, 256-bit, 4000 bps, 초기 64키)
python src\qkd014_sim.py --port 8541 --key-rate-bps 4000 --initial-keys 64
```

### 다른 PowerShell 창에서 호출 예시

```powershell
$base = "http://127.0.0.1:8541"

# 상태 (ETSI GS QKD 014 §5.2 / §6.1)
Invoke-RestMethod "$base/api/v1/keys/SLAVE-SAEB/status"

# 키 2개 요청 (enc_keys §5.3)
$r = Invoke-RestMethod -Method Post "$base/api/v1/keys/SLAVE-SAEB/enc_keys" `
     -ContentType "application/json" -Body '{"number":2}'
$r.keys | Format-Table key_ID

# 같은 key_ID로 복호측 키 수령 (dec_keys §5.4)
$body = @{ key_IDs = @($r.keys | ForEach-Object { @{ key_ID = $_.key_ID } }) } | ConvertTo-Json -Depth 5
Invoke-RestMethod -Method Post "$base/api/v1/keys/MASTER-SAEA/dec_keys" `
     -ContentType "application/json" -Body $body

# 시뮬레이터 전용: 관측·장애 주입 (표준 API 아님)
Invoke-RestMethod "$base/_sim/metrics"
Invoke-RestMethod -Method Post "$base/_sim/fault" -ContentType "application/json" `
     -Body '{"advance_s":10,"link_down":true,"duration_s":60}'
```

Linux/macOS 또는 Git Bash에서 `curl`을 쓴다면:

```bash
curl -s "http://127.0.0.1:8541/api/v1/keys/SLAVE-SAEB/status"
curl -s -X POST "http://127.0.0.1:8541/api/v1/keys/SLAVE-SAEB/enc_keys" \
     -H "Content-Type: application/json" -d '{"number":2}'
curl -s -X POST "http://127.0.0.1:8541/_sim/fault" \
     -H "Content-Type: application/json" -d '{"advance_s":10,"link_down":true,"duration_s":60}'
```

> **검증 환경:** 이 워크스페이스(Linux, Python 3.12.16, pytest 8.4.2)에서 `python3 -m pytest -q` → **25 passed**. 시뮬레이터·테스트는 표준 라이브러리만 쓰므로 Windows Python 3.13에서도 그대로 동작할 것으로 기대합니다.

---

## 4. ETSI GS QKD 014 KME 시뮬레이터 (`src/qkd014_sim.py`)

### 4.1 표준 엔드포인트 (ETSI GS QKD 014 V1.1.1)

| Method | URL | 규격 | 응답 |
| --- | --- | --- | --- |
| GET | `/api/v1/keys/{slave_SAE_ID}/status` | §5.2, §6.1 | Status JSON (`source_KME_ID`, `target_KME_ID`, `master_SAE_ID`, `slave_SAE_ID`, `key_size`, `stored_key_count`, `max_key_count`, `max_key_per_request`, `max_key_size`, `min_key_size`, `max_SAE_ID_count`, 선택 `status_extension.simulator`) |
| GET / POST | `/api/v1/keys/{slave_SAE_ID}/enc_keys` | §5.3, §6.2–6.3 | `{"keys":[{"key_ID":"<uuid>","key":"<base64>"}]}` |
| GET / POST | `/api/v1/keys/{master_SAE_ID}/dec_keys` | §5.4, §6.4 | `{"keys":[{"key_ID":"<uuid>","key":"<base64>"}]}` |
| 오류 | — | §6.5 | `{"message": "...", "details": [...]}` — 400(잘못된 요청), 401(잘못된 SAE/토큰), 503(고갈·장애) |

- **enc_keys 요청(POST):** `number`(기본 1, `max_key_per_request` 이하), `size`(기본 `key_size`; 시뮬레이터는 `key_size`만 지원), `additional_slave_SAE_IDs`(`max_SAE_ID_count` 내), `extension_mandatory`(미지원 → 400), `extension_optional`(무시). GET은 `?number=&size=`만.
- **dec_keys 요청:** POST `{"key_IDs":[{"key_ID":"..."}]}` 또는 GET `?key_ID=<uuid>`. 키는 **한 번만** 전달되며(재전송 시 400 `"one or more keys specified are not found on KME"`), 여러 ID 중 하나라도 없으면 **원자적으로** 400.
- **시뮬레이터 전용(표준 외):**

| Method | URL | 용도 |
| --- | --- | --- |
| GET | `/_sim/metrics` | 시뮬레이션 시각·버퍼·카운터·가용성 스냅샷 |
| POST | `/_sim/advance` | `{"seconds": N}` 결정론적 시계 전진 |
| POST | `/_sim/fault` | `advance_s`, `key_rate_bps`, `link_down`(+`duration_s`/`link_down_duration_s`), `outage`/`kme_outage`(+`duration_s`/`outage_duration_s`), `drop_pool_fraction`, `exhaust`, `key_ids`, `lose_issued_fraction` |

### 4.2 장애·상태 모델

| 개념 | 동작 |
| --- | --- |
| 키 생성 | 시뮬레이션 시각 기준 `key_rate_bps` 비트 누적 → `key_size` 단위로 버퍼(`max_key_count`)에 키 생성. 버퍼가 가득 차면 초과분 폐기(잔여 소수 비트만 유지) |
| 고갈 | `enc_keys`가 요청 수보다 버퍼가 적으면 풀을 건드리지 않고 503 + `enc_error_503_insufficient`, `depletion_first_at` 기록 |
| `link_down` | 키 생성 중단. **이미 버퍼에 있는 키는 `enc_keys`/`dec_keys`로 전달 가능.** duration 종료 시 자동 복구, `link_down_seconds`·`link_down_episodes` 기록 |
| `outage` (`kme_outage`) | KME 서비스 장애: 모든 표준 API가 503, 키 생성도 중단. duration 종료 시 복구, `outage_seconds`·`outage_episodes` 기록 |
| `key_loss` | 전달된(issued) 키 중 지정/비율만큼을 분실 처리 → `dec_keys` 400 |
| `drop_pool_fraction` | 미전달 버퍼 키의 일부 폐기(최신 키부터 결정론적) |
| `latency_ms` / `jitter_ms` | HTTP 응답에 지연 주입(테스트에서는 `running_server(..., latency_sleep=False)`로 비활성) |
| 시간 모델 | 모든 내부 이벤트는 **결정론적 시뮬레이션 시계** `advance(dt)`. CLI 서버는 실시간 monotonic 시간을 `time_scale`배로 pump |
| 선택 인증 | `auth_tokens={"토큰":"SAE_ID"}` 설정 시 `Authorization: Bearer <토큰>` 검사. master 토큰은 `enc_keys`, slave 토큰은 `dec_keys`, 유효 토큰은 `status` 허용. **표준이 정의한 인증 방식이 아닌 시뮬레이터 편의** |

### 4.3 CLI 옵션

```
python src/qkd014_sim.py [--host 127.0.0.1] [--port 8541]
    [--master-sae-id MASTER-SAEA] [--slave-sae-id SLAVE-SAEB]
    [--key-rate-bps 4000] [--key-size 256] [--max-keys 1024] [--initial-keys 64]
    [--max-key-per-request 128] [--max-sae-id-count 0]
    [--latency-ms 0] [--jitter-ms 0] [--no-status-extension]
    [--auth-token TOKEN=SAE_ID ...] [--time-scale 1.0] [--verbose]
```

### 4.4 파이썬 클라이언트

```python
from src.qkd014_sim import KME014Client, running_server, SimulatedKME, KMEConfig

kme = SimulatedKME(KMEConfig(initial_key_count=4, key_rate_bps=256.0))  # 1 key/s @256-bit
with running_server(kme) as srv:          # auto_advance=True 면 실시간 pump 동작
    client = KME014Client(srv.base_url)   # master_sae_id / slave_sae_id / auth_token 지정 가능
    status = client.status()
    keys = client.enc_keys(number=2)["keys"]
    dec = client.dec_keys([k["key_ID"] for k in keys])
    assert [k["key"] for k in dec["keys"]] == [k["key"] for k in keys]
    client.fault(link_down=True, duration_s=5.0)
    client.advance(5.0)
```

테스트 항목: 상태 필드, enc/dec 왕복·중복 수령 거절·원자성, 생성률·고갈·재충전·용량 상한, link down/outage 후 복구, 키 손실·풀 drop·exhaust, 400/401/404/405, 선택 토큰 인증·역할, 동시 `enc_keys` 중복 발급 없음, 실시간 pump, 지연 주입 on/off.

---

## 5. 실험 로드맵 (다음 OpenCode 작업)

1. **M1 (다음):** `src/hybrid_broker.py` — `KME014Client`로 QKD 키 취득 + `cryptography` 네이티브 **ML-KEM-768** 캡슐화 + `HKDF-SHA-256` 결합(`key_ID`·등급·transcript를 `info`에 바인딩), KME 타임아웃 2,000 ms, 503/고갈/타임아웃 시 PQC-only 폴백과 상태 이벤트. `src/tunnel_model.py` — IPsec-like handshake/rekey 상태 머신(시뮬레이션 모델). `tests/test_hybrid_broker.py`.
2. **M2:** `src/policy_broker.py` — `HEALTHY → LINK_DEGRADED → DEGRADED_PQC_ONLY → RESERVED_SATURATED → HELD_QUARANTINE → RECOVERING`, 이벤트(C2/C3) vs 폴링(C1), P0–P3 등급 예약 스케줄러(r%), CBOM 연계 SHA-256 해시 체인 감사(키 재료 기록 금지). `src/kms_sync.py` — SQLite 메타데이터 + 선택 SoftHSM2 2.6.1 PKCS#11(미설치 시 `HSM_accepted=null`). `src/workload.py`, `src/run_experiment.py` — E1–E4, seed, JSONL.
3. **M3:** `EXPERIMENT_PROTOCOL.md` 문턱 사전 등록·동결 → 파일럿 2 seeds → 전체 10-seed 실행 → `paper/artifacts/` SHA-256 봉인 → 표·그림 생성.
4. **M4:** 영문 원고·title page·cover letter(overlap statement)·highlights → 사용자 검토 후 투고.

> 자세한 RQ·가설·변인·E1–E4 절차·Overlap 경계표·위협모형은 [`DESIGN.md`](DESIGN.md) 참고.

---

## 6. GitHub 새 저장소(`leeyonsei78/open_qkd_pqc_e2e`)에 올리기

GitHub App에는 저장소 생성 권한이 없으므로 **사용자가 빈 저장소를 먼저 만든 뒤**, 아래를 실행합니다.

```powershell
cd C:\work\open_qkd_pqc_e2e
git init -b main
git add .
git commit -m "chore: M0 scaffold — ETSI GS QKD 014 KME simulator, design doc, pytest 25"
git remote add origin https://github.com/leeyonsei78/open_qkd_pqc_e2e.git
git push -u origin main
```

- 원격이 이미 있고 이 폴더에서 이어서 시작하는 경우: `git add -A && git commit -m "..." && git push`.
- 이후 실험·원고는 기존 논문 저장소처럼 브랜치(`exp/...`, `paper/...`)로 관리하고 필요할 때 `main`에 머지합니다.
- 산출물 봉인: M3 배치 후 `paper/artifacts/SHA256SUMS`·`manifest_sha256.json`를 생성하고 원자료는 수정하지 않습니다.
