# DESIGN.md — `open_qkd_pqc_e2e` 연구 설계서 및 논문 뼈대

> **저장소(예정):** `leeyonsei78/open_qkd_pqc_e2e` (신규 · 빈 저장소 생성은 사용자, 푸시는 준비 완료 후)
> **저자:** 이종재 (단독 저자, `Independent Researcher`)
> **상태:** M0 설계 초안 + ETSI GS QKD 014 KME 시뮬레이터 스캐폴드 (2026-12-21)
> **타깃:** 구독형($0) SCIE Q2~Q3 — *Journal of Network and Systems Management* / *Computer Standards & Interfaces* / *Telecommunication Systems* 등
> **작업 규칙:** 측정 전에는 결과 수치를 쓰지 않는다. 모든 미측정 값은 `TODO(measure)` 또는 `[가설]`로 표시하고, M3의 봉인된 10-seed 원자료로만 채운다.
> **COSE 분리 원칙:** `qmigrate_poc`(COSE, `COSE-D-26-08410`)의 PostgreSQL Dual-Read/Dual-Write 벤치마크 수치·코드·실험 데이터를 **일절 재사용하지 않는다.** 본 논문은 완전히 새 저장소·새 시뮬레이터·새 데이터셋으로 진행한다.

---

## 0. 한눈에 보기 (Executive Summary)

**한 문장:** QKD(ETSI GS QKD 014) + PQC 하이브리드 전송 터널이 QKD 키 고갈·장애로 열화될 때, 그 상태를 저장 계층(KMS/HSM 키 수명주기)까지 실시간으로 **정책 결합(Cross-Layer Key Policy Coupling)** 하고, **HNDL 민감도·데이터 등급에 따라 희소한 QKD 키 풀을 예약·배분(Grade-Aware Degradation & Pool Scheduling)** 하는 브로커를 설계하고 로컬에서 재현 가능하게 실측한다.

**왜 지금인가**
- 2026-12-21 엑스게이트가 과기정통부·NIA 개방형 양자 테스트베드(서울 KIST – 판교 NIA·TTA – 대전 ETRI 3거점 2구간)에서 **ETSI GS QKD 014 기반 QKD + PQC + QRNG 하이브리드 Layer 3 IPsec VPN(QENC)** 실증에 성공하고 TTA 시험성적서 `TTA-26-04142`를 받았다(산업·표준 사실 인용이며 본 논문의 실측·성적서가 아니다). 전송 계층 하이브리드 VPN은 이제 실증 단계다.
- 그러나 2026년 9~10월 선행 연구는 **"VPN 터널 안에서 패킷이 끊기지 않게"** 하는 데서 멈췄다:
  - `arXiv:2609.01121` (*Sentinel-Based Failover for QKD-Augmented IPsec Tunnels*) — StrongSwan sentinel 기반 QKD 실패 우회, 터널 내부 가용성만 측정.
  - `arXiv:2604.05599` (*PQC-Enhanced QKD Networks: A Layered Approach*) — 다중 홉 QKD 네트워크에서 QKD 상실 시 fail-safe로 터널을 중단(240–720 s).
  - `arXiv:2610.19039` (PQC+QKD 서베이) — Open Problems **O7(배치 운영·가용성 증거 부재, 어떤 메트릭을 보고할 것인가)** 과 **O8(데이터 수명·위협모형별 QKD hedge 가치와 비용)** 을 미해결로 지적.
- 본 논문은 **저장 계층(KMS/HSM/응용 키 작업)과 데이터 등급**이라는 선행 연구의 빈 공간을 채운다.

**기여 (C1–C4)**
1. **C1 — Cross-Layer Key Policy Coupling 브로커:** 터널 열화 상태(`HEALTHY → DEGRADED_PQC_ONLY → RESERVED_SATURATED → HELD_QUARANTINE → RECOVERING`)를 이벤트 기반으로 KMS/HSM 키 주입·로테이션 작업에 전파하여 ① 보안등급 태그, ② CBOM(key_ID) 연동 append-only 감사 로그, ③ 고기밀(G2) 작업 격리/보류를 수행. 상태 전파 지연 p50/p95/p99·감사 정확도 실측.
2. **C2 — Grade-Aware Degradation & QKD Pool Scheduling:** QKD 풀 고갈 시 일괄 PQC 폴백이 아니라, 일반(G0)은 즉시 PQC 폴백, HNDL-critical(G2)은 QKD 예약 풀 우선 할당 또는 정책 기반 보류/격리. FCFS QKD-우선·전체 PQC 폴백 대비 **고등급 QKD 커버리지 유지 시간·time-to-critical-starvation·가용성/지연 트레이드오프** 실측.
3. **C3 — 재현 가능한 ETSI GS QKD 014 테스트베드:** 표준 REST API(`/status`, `/enc_keys`, `/dec_keys`)를 구현한 표준 라이브러리 시뮬레이터 + 키 생성률/버퍼/링크 단절/KME 장애/부분 키 손실/지연 주입 + 결정론적 시뮬레이션 시계 + 10-seed SHA-256 봉인. (M0 스캐폴드 완료.)
4. **C4 — 하이브리드 배치 운영 증거 포맷:** `arXiv:2610.19039` O7이 요구한 가용성·열화 지속시간·복구 시간·감사 오버헤드 최소 보고 메트릭 세트를 실측 예시와 함께 제안. O8의 "데이터 수명별 QKD hedge 가치"를 등급별 QKD 예약 정책의 비용·효과로 구체화.

**범위 밖(명시):** 물리층 QKD 장비·광링크 성능, 다중 홉 trusted-node 라우팅, 정식 보안 증명(formal proof), 인증된 HSM/QRNG, 실제 보험사·금융사 데이터/시스템.

---

## 1. 배경과 선행 연구 공백 (Motivation & Gap)

### 1.1 산업·표준 계기 (사실 인용, 본 논문 실측 아님)

| 항목 | 내용 |
| --- | --- |
| 보도 | 2026-12-21 보안뉴스 「엑스게이트, QKD 연동 양자보안 VPN 실증 성공」 |
| 실증 기관·거점 | 과기정통부·NIA 개방형 양자 테스트베드: 서울 KIST – 판교 NIA·TTA – 대전 ETRI (3거점 2구간) |
| 기술 | ETSI GS QKD 014 기반 QKD 키 공급 + PQC + QRNG 3중 양자보안, Layer 3 IPsec VPN(QENC)에 적용 |
| 인증 | TTA 시험성적서 `TTA-26-04142` |
| 본 논문과의 관계 | 위 실증은 **엑스게이트의 성과**이지 본 논문의 실측이 아니다. 본 논문은 위 아키텍처가 운영에서 마주칠 "QKD 키 고갈·장애 시 저장·응용 계층은 어떻게 반응해야 하는가"를 별도 시뮬레이터 테스트베드에서 다룬다. |

### 1.2 Related Work 및 Gap 표 (심사자 대응 핵심)

| 문헌 | 무엇을 했나 (확인된 사실) | 남긴 공백 → 본 논문이 채우는 것 |
| --- | --- | --- |
| **ETSI GS QKD 014 V1.1.1** (2019-02) | KME–SAE REST 기반 키 전달 API: `GET /status`, `POST/GET /enc_keys`, `POST/GET /dec_keys`, Key container(`key_ID`, `key`), Status·Error 데이터 형식, 400/401/503. | 표준은 **키 전달 인터페이스만** 정의한다. 열화 상태의 저장 계층 전파, 데이터 등급별 키 풀 예약, 감사 연계는 없다. → 본 논문은 표준 API를 그대로 쓰고 상위 Cross-Layer 정책 계층을 설계한다. |
| **`arXiv:2609.01121`** — *Sentinel-Based Failover for QKD-Augmented IPsec Tunnels* (Hernandez-Hernandez et al., 2026-09-01, NetQSA 2026 @ IEEE ICNP 2026) | StrongSwan 플러그인 + RFC 9370 다중 키 교환(X25519 + ML-KEM-768/1024 + ETSI GS QKD 014 QKD). KME 실패 시 **sentinel(전부 0인 key ID)** 로 QKD share를 건너뛰고 X25519+ML-KEM으로 터널을 유지, 다음 rekey에 자동 복구. 33 km 광섬유 테스트베드. Steady-state 전체 인증 103 ms vs classical 61 ms, QKD round +7 ms, IKE_SA_REKEY ML-KEM-768 25 ms·ML-KEM-1024 37 ms, KME 완전 장애에도 보호 트래픽 무중단. 열화 지속시간은 rekey interval에 종속. | **터널 내부 패킷 가용성에만 집중.** 열화 상태는 로그 라벨(`SECURITY DEGRADED`/`RESTORED`)과 rekey 단위로 끝나고 **저장 KMS/HSM·응용 키 작업에 전파되지 않는다.** 모든 트래픽을 동일하게 취급해 데이터 등급·HNDL 수명·QKD 키 풀 예약 개념이 없다. → **G1(Coupling) + G2(Grade-Aware Pool)** 을 채운다. |
| **`arXiv:2604.05599`** — *PQC-Enhanced QKD Networks: A Layered Approach* (Spooren, Neuhold, Ramacher, Hühn, 2026-04-06, IEEE QCNC 2026, DOI `10.1109/QCNC69040.2026.00060`) | 다중 홉 trusted-node QKD 네트워크에 hop별 WireGuard(PSK를 ETSI GS QKD 014로 공급, Arnika가 주입) + end-to-end Rosenpass PQC 계층화. QKD 상실 시 downgrade 공격 방지를 위한 **fail-safe**로 240–720 s 내 데이터 터널 중단(100회 평균 548.42 s)을 실측. 리소스·시스템 평가는 향후 과제. | PQC-only 무중단 폴백이 아니라 **연결 중단** 정책이다. 저장 계층·KMS·키 수명주기와의 연동이 없고, 트래픽 등급·QKD 키 희소성 배분이 없다. → **G1 + G2**, 그리고 O7의 가용성·운영 증거로 보완. |
| **`arXiv:2610.19039`** — *Combining PQC and QKD: Taxonomy, Constructions, Proofs, Standards, Deployments and Open Problems* (Alotaibi, Fetais, Al-Kuwari, 2026-10-13) | PQC+QKD 분류·구성·증명·표준·배치 서베이와 Open Problems O1–O8. **O7(Deployment economics and operational evidence):** 하이브리드 PQC–QKD 배치의 peer-reviewed 가용성·장애·비용 데이터가 없고 "어떤 메트릭을 보고해야 비교 가능한가"가 미해결. **O8(The value question):** 어떤 데이터 수명·위협모형에서 QKD hedge가 PQC 다양성(ML-KEM+HQC 등)보다 가치가 있으며 비용은 얼마인가. 그 외 O2(ETSI 004·KMS 경유 전체 키 전달 경로 증명), O3(KMS·trusted relay 공유 인프라 위협모형). | 서베이·분류·증명 중심이라 **실증·운영 데이터·정책 설계 제안이 없다.** → 본 논문은 **O7**(운영·가용성 증거·보고 메트릭)과 **O8**(데이터 수명/HNDL 민감도 기반 QKD 키 배분의 비용·가치)에 직접 응답한다. O2/O3는 위협모형·한계 절(§8)에서 인용한다. |
| RFC 9370 (IKEv2 Multiple Key Exchanges), FIPS 203 (ML-KEM), RFC 5869 (HKDF) | 하이브리드 키 교환·KEM·KDF 배경 표준. | 배경으로만 인용하며, 표준 준수·구현 디테일은 §4·§5. |

### 1.3 두 가지 핵심 공백 (Open Problems → 본 논문의 축)

- **G1 — Cross-Layer Key Policy Coupling (전송↔저장 상태 연동 정책 결합):**
  선행 연구는 VPN 터널 내부의 패킷 전송 유지에만 그친다. 본 논문은 QKD 링크가 `DEGRADED (PQC-only)` 상태로 떨어졌을 때, 그 터널을 통과하는 **응용·KMS/HSM 키 주입·저장 작업**까지 실시간으로 ① **보안등급 강등 태그 + CBOM 연동 감사 로그**를 남기고, ② 정책에 따라 **고기밀(G2) 트래픽/키 작업을 격리(보류)하거나 예약 키로만 처리**하는 Cross-Layer 브로커를 설계·측정한다.
- **G2 — Grade-Aware Degradation & Pool Scheduling (데이터 등급·HNDL 민감도 기반 동적 폴백):**
  QKD 키 풀이 고갈될 때 모든 트래픽을 똑같이 PQC로 내리는 대신, **일반 트래픽은 PQC 폴백**, **장기 HNDL 고기밀 데이터(예: 금융/보험 핵심 원장·키 백업·장기 보존 레코드)는 QKD 키 우선 할당(reservation) 또는 정책 기반 보류/격리**를 수행했을 때의 QKD 키 고갈 방지 효과·지연·가용성 트레이드오프를 실험한다.

---

## 2. 논문 제목 후보

| 순위 | 영문 제목 후보 | 국문 제목 후보 | 비고 |
| --- | --- | --- | --- |
| **A (추천)** | **Cross-Layer Key Policy Coupling for Hybrid QKD–PQC Tunnels and KMS Storage: Grade-Aware Degradation and QKD Pool Scheduling** | QKD–PQC 하이브리드 터널과 저장 계층의 교차 계층 키 정책 결합: 등급 인지형 열화와 QKD 키 풀 스케줄링 | 두 기여(Coupling + Grade-Aware)가 제목에 모두 드러남. 저널(JNSM/CSI) 적합. |
| B | When the Quantum Link Degrades: Coupling Transport-Layer QKD+PQC Failover with Storage Key Lifecycle Policy | 양자 링크가 열화될 때: 전송 계층 QKD+PQC 폴백과 저장 키 수명주기 정책의 결합 | 호기심형. 학회 발표용으로도 가능. |
| C | Grade-Aware Degradation of Hybrid QKD–PQC Transport-to-Storage Security: An ETSI GS QKD 014 Testbed Study | 하이브리드 QKD–PQC 전송↔저장 보안의 등급 인지형 열화: ETSI GS QKD 014 테스트베드 연구 | 실증·방법론 강조. Computer Standards & Interfaces에 맞는 표준 강조. |
| D | From Quantum Link to Vault: Cross-Layer Policy Coupling and QKD Key Pool Reservation for HNDL-Sensitive Data | 양자 링크에서 금고까지: HNDL 민감 데이터를 위한 교차 계층 정책 결합과 QKD 키 풀 예약 | 응용(보험·금융) 강조. |

**추천:** A안. 부제에서 두 축(Grade-Aware Degradation + Pool Scheduling)을 명시하고, 본문·초록에서 `arXiv:2609.01121`·`2604.05599`·`2610.19039`와의 차이를 첫 단락에 적는다.

---

## 3. 연구 질문(RQ1–RQ4) 및 가설

> 아래의 수치는 **측정 전 가설·사전 등록 문턱 후보**이며 결과가 아니다. 정확한 문턱값은 M3 파일럿(2 seeds) 뒤 `EXPERIMENT_PROTOCOL.md`에 동결하고, 전체 10-seed 실행 전에 고정한다. 결과 칸은 모두 `TODO(measure)`.

| RQ | 질문 (한 줄) | 주 가설 | 주 지표 | 실험 |
| --- | --- | --- | --- | --- |
| **RQ1** | QKD 열화 상태가 전송 터널에서 저장 계층(KMS/HSM 키 작업)까지 얼마나 빠르고 정확하게 전파되는가? | H1: 이벤트 기반 결합(C2)은 폴링(C1)·독립(C0)보다 p95 전파 지연이 유의하게 낮고, 열화 구간 G2 키 작업의 태그 정확도 100%·감사 누락 0. | 전파 지연 p50/p95/p99(ms), 태그 정확도(%), 감사 완전성(%), stale-state window(ms) | E1 |
| **RQ2** | QKD 풀 고갈 시 등급 인지형 예약·스케줄링(P2/P3)이 FCFS(P0)·전체 PQC 폴백(P1)보다 고등급(HNDL-critical) QKD 커버리지를 얼마나 지키고, 일반 트래픽 비용은 얼마인가? | H2: P2 예약 정책은 P0 대비 G2 QKD 커버리지 유지 시간·time-to-critical-starvation을 늘리고 G2 PQC-only 강등 노출을 줄인다. G0 가용성은 사전 문턱 이상 유지, 지연 증가는 제한적. P3는 G2 커버리지를 최대로 유지하되 G2 대기/보류가 증가. | G2 QKD coverage(%), time-to-critical-starvation(s), QKD 키 사용 효율/낭비(%), G0/G1/G2 지연 p95, 가용성(%), 처리량 | E2 |
| **RQ3** | QKD KME 장애·링크 단절·고갈·부분 키 손실 중 교차 계층 결합이 핸드셰이크/rekey 지연, 폴백 전환 중단 시간, 저장 키 작업 지연·처리량·가용성·복구 시간에 미치는 영향은? 진행 중 작업은 무손실인가? | H3: 결합(C2/C3) 도입은 HEALTHY 기저 구간의 rekey 지연·E2E 처리량에 사전 문턱 이하의 오버헤드만 주며, 장애 중에도 PQC 폴백으로 저장 키 작업 실패율·진행 중 작업 손실 0. | rekey 지연 p50/p95/p99(ms), 폴백 전환 중단 시간(ms), KMS/HSM key-op 지연 p50/p95/p99(ms), E2E 처리량(ops/s), 가용성(%), 복구 시간(s), in-flight loss count | E3 |
| **RQ4** | 열화·폴백 의사결정을 재현·감사 가능하게 만드는 최소 운영 증거 집합은 무엇이고, append-only 감사 로그의 오버헤드·변조 탐지는 어떤가? | H4: 해시 체인 감사 로그는 키 재료 없이 열화 구간·정책 결정·폴백 사유를 100% 재구성하며, 지연 오버헤드는 사전 문턱 이하이고 1건 변조 시 탐지된다. | 감사 재구성 정확도(%), 변조 탐지율(%), 기록당 바이트, 지연 오버헤드(%), 저장 오버헤드(%) | E4 |

### 3.1 RQ1 — Cross-Layer 상태 전파·정책 결합

- **동기:** `arXiv:2609.01121`은 KME 실패 시 터널이 계속 동작하도록 만들지만, 그 사실은 터널 로그와 rekey마다의 결정에 머문다. 운영자·KMS/HSM·응용은 "지금 이 터널을 지나는 키 작업이 QKD 보호를 잃었는가"를 실시간으로 알 수 없다.
- **설계 질문:** ① 상태 이벤트(`tunnel.state_changed`)를 소비하는 정책 브로커가 KMS/HSM 메타데이터와 CBOM 감사 로그에 보안등급 태그를 쓰기까지의 지연은? ② 이벤트 기반(C2) vs 주기 폴링(C1) vs 독립(C0)의 차이는? ③ 열화 구간에 실행된 고기밀 키 작업이 정확한 태그(`PQC_ONLY_DEGRADED`, `QKD_RESERVED`, `HELD_AWAITING_QKD` 등)와 감사 레코드를 남기는 비율은?
- **가설 H1 (반증 가능):** C2의 p95 전파 지연은 C1의 폴링 주기(예: rekey interval 30 s)보다 유의하게 낮으며(목표: rekey interval의 1% 미만, 예: < 300 ms — M3 사전 등록), C2/C3에서 열화 구간 G2 작업의 태그 정확도 100%, 감사 누락 0, stale-state window(p95) < 사전 문턱. **반증:** C2 p95 전파 지연이 폴링 주기 이상이거나, G2 감사 누락 ≥ 1건 또는 오태그 발생.
- **측정:** `t_tag − t_event`(ms; p50/p95/p99), 태그 정확도, 감사 완전성, stale-state window, 이벤트 유실 수.
- **실험:** E1. 결과: `TODO(measure)`.

### 3.2 RQ2 — 등급 인지형 열화·QKD 풀 스케줄링

- **동기:** QKD 키는 비싸고 느리게 생성되는 희소 자원이다. `arXiv:2609.01121`·`2604.05599`는 모든 트래픽을 동일하게 취급하고, 풀이 고갈돼도 "QKD 없이 PQC로" 또는 "중단"이라는 이분법뿐이다. `arXiv:2610.19039` O8은 데이터 수명·위협모형별로 QKD hedge의 가치가 다르다고 지적한다.
- **등급 정의(합성 정책 클래스):**

| 등급 | 예시(합성 워크로드, 실제 사내 데이터 아님) | HNDL 노출 창 | HEALTHY | 열화 시 정책 |
| --- | --- | --- | --- | --- |
| **G0 General** | 단기 조회·세션성 키 주입/래핑 | 분~시간 | QKD 하이브리드(여유 시) | 즉시 PQC-only 폴백 허용 |
| **G1 Record/Bulk** | 운영 기록·배치·키 로테이션 | 수년 | QKD 하이브리드 best-effort | PQC-only 폴백 허용, 태그 기록 |
| **G2 HNDL-critical** | 장기 보존(수십 년) 원장 키, 키 백업, 마스터 키 래핑 | 수십 년 | QKD 우선 | **P2:** QKD 예약 풀(reservation r%) 우선 할당, 소진 시 escalation 태그와 함께 PQC-only. **P3:** 예약 소진 시 `HELD_QUARANTINE`(보류) 후 복구 시 재개 |

- **정책 비교:**

| 정책 | 설명 | 목적 |
| --- | --- | --- |
| **P0 `FCFS_QKD_FIRST`** | 도착 순서대로 QKD 키 소진, 고갈 시 전부 PQC | 현행 단순 baseline |
| **P1 `PQC_FALLBACK_ALL`** | 열화 시작 시 모든 등급 즉시 PQC-only | 가용성 최대, QKD hedge 포기 |
| **P2 `GRADE_RESERVATION`** | QKD 풀의 r%를 G2 전용으로 예약, G0/G1은 PQC 폴백, G2는 예약 우선 | 제안 정책(권장) |
| **P3 `GRADE_RESERVATION_QUARANTINE`** | P2 + 예약 소진 시 G2는 보류(격리)하고 복구 후 재개 | HNDL 최우선, 지연 감수 |

- **가설 H2 (반증 가능):** P2는 P0 대비 G2 QKD coverage와 time-to-critical-starvation을 유의하게 늘리고 G2 PQC-only 강등 비율을 줄인다. G0 가용성은 사전 문턱(예: ≥ 99%) 이상, G0 p95 지연 증가는 제한적(예: ≤ 2× P0). P3는 G2 QKD coverage 최대지만 G2 보류 대기 시간·보류 작업 수가 증가한다. **반증:** P2의 G2 커버리지/생존시간 개선 없음, 또는 G0 가용성·지연이 사전 문턱 위반.
- **측정:** G2 QKD coverage(%), time-to-critical-starvation(s), G0/G1/G2 지연 p50/p95/p99, 가용성, 처리량, QKD 키 사용 효율/낭비(%), 보류 작업 수·대기 시간.
- **실험:** E2. 결과: `TODO(measure)`.

### 3.3 RQ3 — 열화·폴백·복구 성능과 가용성

- **동기:** QKD 키 고갈·장애 시 PQC 자동 폴백의 전환 지연, rekey/handshake 지연, End-to-End 처리량·가용성·복구 시간을 새로 측정한다. **COSE의 PostgreSQL 벤치마크는 재사용하지 않는다.**
- **가설 H3 (반증 가능):** C2/C3는 HEALTHY 기저 구간에서 C0 대비 rekey 지연·E2E 처리량에 사전 문턱 이하 오버헤드(예: p95 지연 +≤ 5%, 처리량 −≤ 5%)만 준다. KME outage·link down·풀 고갈 중에도 ① 데이터 경로는 폴백으로 무중단(기존 키+PQC 폴백), ② 저장 키 작업 실패율 0, ③ 진행 중(in-flight) 키 작업 손실 0, ④ 장애 해제 후 `RECOVERING → HEALTHY` 복귀. **반증:** 기저 구간 오버헤드가 문턱 초과, 또는 열화 중 작업 손실/오류 ≥ 1건, 또는 복구 실패.
- **측정:** 핸드셰이크·rekey 지연 p50/p95/p99(ms), 폴백 전환 중단 시간(ms), KMS/HSM 키 작업 지연 p50/p95/p99(ms), E2E 처리량(key ops/s), 가용성(%), 복구 시간(s), in-flight loss count.
- **실험:** E3. 결과: `TODO(measure)`.

### 3.4 RQ4 — 감사 가능성·운영 증거·오버헤드

- **동기:** `arXiv:2610.19039` O7은 하이브리드 PQC–QKD 배치의 peer-reviewed 운영·가용성 데이터가 없다고 지적하며 "어떤 메트릭을 보고할 것인가"를 묻는다. 본 논문은 최소 운영 증거 집합을 제안한다: ① 상태 전이 이력(HEALTHY/DEGRADED/…), ② QKD `key_ID` 계보(키 재료 제외), ③ 데이터 등급·정책 결정(서빙 QKD vs PQC vs 보류), ④ 폴백 사유(503 timeout/exhaustion/link_down/key_loss), ⑤ 열화 지속시간·복구 시각, ⑥ CBOM 자산 연계, ⑦ 감사 레코드 해시 체인.
- **가설 H4 (반증 가능):** append-only SHA-256 해시 체인 감사 로그를 켰을 때 ① 열화 구간·정책 결정·폴백 사유를 100% 재구성 가능, ② 키 재료 0건 기록(검사), ③ 지연 오버헤드·저장 오버헤드가 사전 문턱 이하, ④ 레코드 1건 변조 시 체인 검증이 탐지. **반증:** 재구성 누락, 키 재료 기록 발견, 문턱 초과, 또는 변조 미탐지.
- **측정:** 감사 재구성 정확도(%), 변조 탐지율(%), 레코드당 바이트, 지연 오버헤드(%), 저장 오버헤드(%).
- **실험:** E4. 결과: `TODO(measure)`.

---

## 4. 시스템 아키텍처

### 4.1 4-node 체인 (요약)

```
[ETSI GS QKD 014 KME Simulator] <--> [Hybrid Key Broker (QKD + ML-KEM + QRNG)]
        <--> [Transport Tunnel] <--> [KMS/SoftHSM2 Key Lifecycle Sync] <--> [Graded Workloads]
                    ^                          ^
                    +--> [Cross-Layer Policy Broker / State Bus] <--+  (상태 전파·보안등급 태그·감사)
```

### 4.2 상세 아키텍처 (ASCII)

```
                      +----------------------------------------------------------------+
                      | Workload Generator (synthetic, graded key operations)          |
                      |   G0 General   |   G1 Record/Bulk   |   G2 HNDL-critical       |
                      +-------------------------------+--------------------------------+
                                                      | (A) key inject / rekey / wrap (+ grade)
                                                      v
+-------------------------------------------------------------------------------------------+
| KMS/SoftHSM2 Key Lifecycle Sync                                                           |
|   states: ACTIVE -> ROTATING -> DEGRADED_PQC -> HELD_QUARANTINE -> RECOVERING             |
|   applies security-grade tag; writes audit moment; SQLite metadata store (NOT COSE PG)    |
+----------------^---------------------------------------------------------+----------------+
                 | (C) state event + tag  [C2/C3]                           | (D) append-only audit
                 |     or polling [C1]                                      v
+----------------+---------------------------------------+   +--------------------------------+
| Cross-Layer Policy Broker / State Bus                  |<->| CBOM-linked Audit Log          |
|   HEALTHY -> LINK_DEGRADED -> DEGRADED_PQC_ONLY        |   |  key_ID provenance, grade,     |
|     -> RESERVED_SATURATED -> HELD_QUARANTINE           |   |  fallback reason, durations,   |
|     -> RECOVERING -> HEALTHY                           |   |  SHA-256 hash chain            |
|   grade-aware QKD pool scheduler / reservation (P2/P3) |   |  NO key material               |
+----------------+---------------------------------------+   +--------------------------------+
                 | (B) reserve / grant / quota per grade
                 v
+-------------------------------------------------------------------------------------------+
| Hybrid Key Broker (QKD + ML-KEM + QRNG)                                                    |
|   QKD share : 256-bit key via ETSI GS QKD 014 (key_ID; enc_keys / dec_keys)                |
|   PQC share : ML-KEM-768 (FIPS 203, native `cryptography`)                                 |
|   QRNG      : modeled by CSPRNG (hardware QRNG out of scope)                               |
|   combiner  : HKDF-SHA-256(QKD key || ML-KEM secret || transcript; key_ID bound in info)  |
+----------------^--------------------------------------------------------+------------------+
                 | (1) ETSI GS QKD 014 REST (HTTP/JSON)                    | (2) session key,
                 |     GET  /api/v1/keys/{slave_SAE_ID}/status            |     key_ID, state
                 |     POST /api/v1/keys/{slave_SAE_ID}/enc_keys          v
                 |     POST /api/v1/keys/{master_SAE_ID}/dec_keys   +------------------------+
                 |                                                  | Transport Tunnel       |
+----------------+-------------------------------------+            |  IPsec-like handshake/ |
| ETSI GS QKD 014 KME Simulator (src/qkd014_sim.py)   |<-key_ID--->|  rekey state machine   |
|   key generation rate, buffer capacity,              |            |  QKD+PQC <-> PQC-only  |
|   fault injection: link down / KME outage /          |            |  emits DEGRADED /      |
|   key loss / pool drop / latency                     |            |  RESTORED events       |
+------------------------------------------------------+            +------------------------+
```

**흐름 설명**
1. **(1)** Hybrid Key Broker가 `KME014Client`로 표준 API(`status`, `enc_keys`, `dec_keys`)를 호출해 256-bit QKD 키와 `key_ID`를 얻는다. master 측 `enc_keys`와 slave 측 `dec_keys`가 같은 키를 한 번씩 받는다.
2. **(2)** 브로커는 QKD 키와 ML-KEM-768 shared secret을 HKDF-SHA-256으로 결합해 세션 키를 만들고, `key_ID`·QKD 사용 여부·열화 상태를 Transport Tunnel에 넘긴다. KME 503/타임아웃/고갈이면 상태를 `DEGRADED_PQC_ONLY`로 바꾸고 PQC-only(ML-KEM-768, 필요 시 X25519 병기) 핸드셰이크로 폴백한다.
3. **(C)** Transport Tunnel의 상태 이벤트를 Cross-Layer Policy Broker가 받아 `HEALTHY/LINK_DEGRADED/DEGRADED_PQC_ONLY/RESERVED_SATURATED/HELD_QUARANTINE/RECOVERING` 상태 머신을 갱신하고, 이벤트 기반(C2/C3) 또는 폴링(C1)으로 KMS/SoftHSM2 Key Lifecycle Sync에 **보안등급 태그**를 쓴다.
4. **(B)/(A)** KMS의 키 작업 요청은 등급(G0/G1/G2)을 달고 브로커 스케줄러에 도달한다. P2/P3에서는 G2용으로 예약된 QKD 풀 비율 r%를 보호하고, G0/G1은 PQC 폴백 혹은 남는 QKD를 best-effort로 쓴다. G2가 예약을 소진하면 P2는 escalation 태그와 함께 PQC-only, P3는 `HELD_QUARANTINE`으로 보류한다.
5. **(D)** 모든 상태 전이·정책 결정·폴백 사유·key_ID 계보·지속시간이 CBOM 연계 append-only 해시 체인 감사 로그에 남는다(키 재료 없음).

### 4.3 구성요소별 책임 (M0/M1/M2 매핑)

| 구성요소 | 책임 | 구현 시점 | 상태 |
| --- | --- | --- | --- |
| `ETSI GS QKD 014 KME Simulator` (`src/qkd014_sim.py`) | 표준 `/status`·`/enc_keys`·`/dec_keys`(GET/POST), 결정론적 시뮬레이션 시계, 생성률·버퍼 용량·고갈, 장애 주입(link down/outage/key loss/pool drop/latency), `/_sim` 메트릭, 선택 bearer 인증, stdlib 클라이언트·CLI | M0 | **완료 (pytest 25 passed)** |
| `Hybrid Key Broker (QKD + ML-KEM + QRNG)` | QKD 키 획득·검증, ML-KEM-768 캡슐화, HKDF-SHA-256 결합, KME 타임아웃(예: 2000 ms — `2609.01121` 비교 가능값), 상태 이벤트 발행, PQC-only 폴백 | M1 | 예정 |
| `Transport Tunnel` | IPsec-like 핸드셰이크/rekey 상태 머신(시뮬레이션 모델; 커널 IPsec 아님), QKD+PQC ↔ PQC-only 전환, `DEGRADED`/`RESTORED` 이벤트 | M1 | 예정 |
| `Cross-Layer Policy Broker / State Bus` | 상태 머신, 이벤트 기반(C2/C3) vs 폴링(C1) 상태 전파, 등급별 QKD 풀 예약·스케줄러(P0–P3), 보안등급 태그 | M2 | 예정 |
| `KMS/SoftHSM2 Key Lifecycle Sync` | 키 상태 메타데이터(SQLite; COSE PostgreSQL 벤치마크 미사용), 등급별 키 주입/로테이션/래핑, SoftHSM2 2.6.1 PKCS#11(집 PC; 미설치 시 `HSM_accepted=null`로 정직 표기) | M2 | 예정 |
| `CBOM-linked Audit Log` | append-only JSONL + SHA-256 해시 체인, key_ID 계보·등급·폴백 사유·지속시간, 변조 검증 | M2 | 예정 |
| `Workload Generator` | 합성 G0/G1/G2 키 작업, 부하·혼합비·버스트 제어 | M2 | 예정 |

### 4.4 Cross-Layer 상태 머신 및 보안등급 태그

| 상태 | 의미/트리거 | Tunnel 동작 | KMS/저장 동작 (정책 C2/C3) | 보안등급 태그 |
| --- | --- | --- | --- | --- |
| `HEALTHY` | link up, KME 정상, 풀 > watermark | QKD+PQC 하이브리드 | 정상 키 주입·로테이션 | `QKD_HYBRID` |
| `LINK_DEGRADED` | link down 또는 KME outage, 단 버퍼에 쓸 수 있는 키 존재 | 남은 버퍼 키로 하이브리드 지속(정책에 따라 보존) | G0/G1은 PQC 선호, G2는 예약 버퍼 사용 | `QKD_BUFFER_ONLY` |
| `DEGRADED_PQC_ONLY` | KME 503/타임아웃/버퍼 소진으로 QKD share 불가 | PQC-only(ML-KEM-768)로 핸드셰이크/rekey 완료 | G0/G1 PQC-only 허용+태그, G2는 정책(P2 escalation/P3 보류) | `PQC_ONLY_DEGRADED` |
| `RESERVED_SATURATED` | 풀이 G2 예약분만 남음(P2/P3) | 신규 G0/G1 세션은 PQC-only, G2는 QKD | G0/G1 PQC 강제, G2 예약 소비 | `QKD_RESERVED` |
| `HELD_QUARANTINE` | G2 예약 소진 + P3 정책 | G2 키 작업 보류·대기열, G0/G1은 PQC-only로 계속 | G2 키 작업 대기(격리), 복구 시 재개 | `HELD_AWAITING_QKD` |
| `RECOVERING` | link/KME 복구, 풀 재충전 중(watermark 미달) | QKD 시도·실패 시 PQC 폴백 | G2 예약 재충전, 보류 작업 승인 전 검증 | `SECURITY_RECOVERING` → `QKD_HYBRID` |

### 4.5 하이브리드 키 결합·보안 경계 메모

- **결합 방식(프로토타입):** `ML-KEM-768` 캡슐화 → shared secret; QKD 256-bit 키(ETSI GS QKD 014 `key_ID`·base64 key)와 함께 `HKDF-SHA-256(salt, ikm = qkd_key || mlkem_shared_secret || transcript, info = "open_qkd_pqc_e2e/v1|key_ID=<id>|grade=<g>")`로 세션 키 파생. `key_ID`를 KDF 문맥에 묶어 `arXiv:2610.19039` O2가 지적한 "unbound identifier" 위험을 설계상 완화하되, **정식 보안 증명은 범위 밖**임을 명시한다.
- **QRNG:** 프로토타입에서는 CSPRNG(`secrets`/`os.urandom`)로 모델링한다. 하드웨어 QRNG 실측·성능 주장은 하지 않는다.
- **KMS 경계:** `arXiv:2610.19039` O3은 KMS가 ETSI 014/004 키를 보는 공유 인프라 위험을 지적한다. 본 논문의 브로커는 감사 로그에 키 재료를 남기지 않고, 가능하면 결합을 엔드포인트에서 수행하는 설계를 전제로 한다(프로토타입은 단일 호스트 모델).
- **타임아웃:** KME 응답 대기는 기본 2,000 ms로 두어 `arXiv:2609.01121`의 설정과 비교 가능하게 하고, 민감도 분석(E3)에서 {200, 1000, 2000} ms를 확인한다.

---

## 5. 실험 설계 (Experimental Method)

### 5.1 실험 환경 (0원 로컬·합성 데이터)

| 구성요소 | 선택 | 비고 |
| --- | --- | --- |
| 실행 위치 | 집 Windows 11 PC (Python 3.13) + OpenCode | 현재 스캐폴드는 Linux/Python 3.12.16·pytest 8.4.2에서 검증. 시뮬레이터는 표준 라이브러리만 사용 |
| KME | `src/qkd014_sim.py` (ETSI GS QKD 014 v1.1.1) | 표준 API + `/_sim` 장애 주입·메트릭 |
| PQC | ML-KEM-768 (`cryptography` native, FIPS 203) | `kyber-py` 순수 파이썬 폴백은 선택(교차검증용) |
| 하이브리드 KDF | HKDF-SHA-256 (RFC 5869) | `key_ID`·등급·transcript 문맥 결합 |
| 전송 터널 | IPsec-like 핸드셰이크/rekey 상태 머신 모델 | StrongSwan 실구성은 M1 선택 확장(향후 과제). 커널 IPsec이라고 주장하지 않음 |
| KMS/HSM | 메타데이터 SQLite + SoftHSM2 2.6.1(PKCS#11, 집 PC) | **COSE의 PostgreSQL Dual-Read 실험·수치 미사용.** SoftHSM2 미설치 시 소프트웨어 키 저장소로 대체하고 `HSM_accepted=null`로 표기 |
| 감사 | JSONL append-only + SHA-256 해시 체인 | 키 재료 기록 금지 검사 포함 |
| 워크로드 | 합성 G0/G1/G2 키 작업 | 실제 보험·계약·고객 데이터 0% |
| 비용 | 외부 API·클라우드·실자금 0원 | 전부 로컬 |

### 5.2 변인 (Independent / Controlled / Dependent Variables)

**독립 변인 (IV)**

| 변인 | 수준 | 의미 |
| --- | --- | --- |
| **V1 QKD 키 생성률** | `{1, 4, 16}` keys/s @256-bit (= 256 bps, 1 kbps, 4 kbps) | 시뮬레이션 파라미터. 벤더 실측값이 아님을 명시하고 민감도로 해석 |
| **V2 장애 모드** | `none`, `link_down`, `kme_outage`, `key_exhaustion`, `partial_key_loss(20%)`, `latency_spike(500 ms)` | 지속시간 `{30 s, 120 s}`, steady state 진입 후 주입 |
| **V3 교차 계층 결합 모드** | `C0_independent`(저장 계층 무지), `C1_polling_tag`(rekey/폴링 주기마다 태그), `C2_event_tag`(이벤트 기반 태그+감사), `C3_event_quarantine`(C2 + G2 보류/격리) | RQ1·RQ3 |
| **V4 스케줄링 정책** | `P0_FCFS_QKD_FIRST`, `P1_PQC_FALLBACK_ALL`, `P2_GRADE_RESERVATION`, `P3_GRADE_RESERVATION_QUARANTINE`; 예약 비율 `r ∈ {10, 25, 40}%` (P2/P3) | RQ2 |
| **V5 워크로드 혼합·부하** | 혼합비 `G0/G1/G2 ∈ {70/20/10, 50/30/20}`; 제공 부하 `{1×, 2×, 4×}` 지속 가능 처리량 대비 | RQ2·RQ3 |
| **V6 rekey interval** (E3 민감도) | `{10, 30, 60}` s | `2609.01121` 열화 지속시간 종속성과 비교 |
| **V7 시드** | 10 seeds (예: `20261221`–`20261230`, M3에서 동결) | 모든 정책·모드에 동일 seed를 짝지어(paired) 적용 |

**통제 변인:** key size 256 bit, 버퍼 용량 1024 keys(민감도 필요 시 256/1024), `max_key_per_request` 8, KME 타임아웃 2,000 ms(민감도 {200, 1000, 2000} ms), ML-KEM-768 백엔드·해시 SHA-256 고정, 단일 머신·동일 OS, 시뮬레이션 시계 결정론(이벤트 시간은 simulated time; 암호 연산 시간은 실측 wall-clock으로 분리 기록), 실행 순서 무작위화 또는 seed 짝지음.

**종속 변인 (DV) 및 측정 정의**

| 지표 | 정의·수식 | 단위 |
| --- | --- | --- |
| 핸드셰이크/rekey 지연 | 터널 핸드셰이크·rekey 완료까지 시간의 p50/p95/p99 (암호 연산 실측 + 시뮬레이션 네트워크/KME 지연을 분리 표기) | ms |
| 폴백 전환 중단 시간 | QKD 경로 불가 시점 → PQC-only로 첫 키 작업이 성공한 시점 | ms |
| 상태 전파 지연 | `t_tag(KMS/감사 태그 기록) − t_event(Tunnel 상태 이벤트)` p50/p95/p99 | ms |
| stale-state window | 실제 상태 전이 후 KMS가 옛 상태로 남아 있는 시간 | ms |
| 태그 정확도 / 감사 완전성 | 열화 구간 키 작업 중 올바른 보안등급 태그 비율 / 감사 레코드가 있어야 할 작업 중 기록된 비율 | % |
| KMS/HSM key-op 지연 | 등급별 키 주입·로테이션·래핑 지연 p50/p95/p99 | ms |
| G2 QKD coverage | 열화 구간(또는 전체 실행) G2 작업 중 QKD share로 처리된 비율 | % |
| time-to-critical-starvation | 열화 시작 → G2가 처음으로 예약 QKD를 못 쓰게 된 시점(PQC 강등 또는 보류) | s |
| QKD 키 효율/낭비 | 유효 사용 QKD 키 수 ÷ 생성 키 수; 폐기·미사용 비율 | % |
| E2E 처리량 | 단위 시간당 성공한 키 작업 수 | key ops/s |
| 가용성 | 성공 요청 ÷ 유효 요청 (장애로 인한 실패 포함; 정책 위반 400 제외) | % |
| 복구 시간 | 장애 해제 → `HEALTHY` 복귀·예약 풀 재충전 완료 | s |
| in-flight loss | 장애·전환 중 실패·중복·손실된 진행 중 키 작업 수 | 건 |
| 감사 오버헤드 | 감사 ON vs OFF 지연·저장 바이트 차이; 재구성 정확도; 변조 탐지율 | % / 건 |
| 봉인 | 원자료 JSONL·설정·환경 매니페스트 SHA-256 | 64 hex |

### 5.3 실험 시나리오 E1–E4

| ID | 질문 | 고정·변화 요인 | 절차 | 반복 | 산출 파일 |
| --- | --- | --- | --- | --- | --- |
| **E1** | RQ1 | V3 {C0,C1,C2,C3} × V2 {link_down, kme_outage, key_exhaustion} × 10 seeds; 각 seed당 5회 주입 = 600 episode (또는 C0/C1/C2만 450) | 120 s HEALTHY → 장애 주입(30 s) → 120 s 복구. 터널 상태 이벤트 시각과 KMS 태그·감사 레코드 시각을 기록해 전파 지연·정확도 계산 | 10 seeds | `paper/artifacts/E1_coupling.jsonl` |
| **E2** | RQ2 | V4 {P0,P1,P2,P3} × V1 {1,4,16} keys/s × V5 혼합 2종 × r {10,25,40}% × 10 seeds; 시뮬레이션 1,800 s/run, 부하 {2×} 기본(민감도 1×/4×는 부분 요인) | 고정 seed 쌍대 비교. 풀 고갈·회복 반복 하에서 G2 coverage, time-to-critical-starvation, 가용성, 지연, QKD 효율 기록 | 10 seeds | `paper/artifacts/E2_scheduling.jsonl` |
| **E3** | RQ3 | V3 {C0,C2,C3} × V2 6종 × V6 rekey {10,30,60}s × 10 seeds | 120 s HEALTHY → 60 s 장애 → 120 s 복구. rekey/handshake, 폴백 전환, key-op 지연, E2E 처리량, 가용성, 복구 시간, in-flight loss 기록. 타임아웃 민감도 {200, 1000, 2000} ms 부분 요인 | 10 seeds | `paper/artifacts/E3_performance.jsonl` |
| **E4** | RQ4 | 감사 ON/OFF × {C2,C3} × 10 seeds + 변조 테스트(레코드 1건 변조 × 30회) | 감사 ON/OFF 오버헤드, 열화 구간 재구성 정확도, 키 재료 0건 검사, 해시 체인 변조 탐지율 | 10 seeds + 30 변조 | `paper/artifacts/E4_audit.jsonl` |

**실행 순서:** M2 하네스 완성 → M3 파일럿(seed 2개)으로 분산·타이밍 확인 및 `EXPERIMENT_PROTOCOL.md` 문턱 동결(사전 등록) → 전체 10-seed 실행 → 봉인 → 표·그림 생성 → 결과 기술. 이상치·실패 실행도 삭제하지 않고 표시한다.

### 5.4 통계 분석

- 조건별 중앙값·IQR과 seed 단위 부트스트랩 95% 신뢰구간.
- 동일 seed 쌍대 비교(paired): Wilcoxon signed-rank(또는 paired bootstrap) + 효과크기(rank-biserial/Cliff's delta) 보고. p값 단독 보고 지양, 원시 차이와 CI 병기.
- RQ별 **주 지표 1개**를 사전 지정(RQ1 전파 p95, RQ2 G2 QKD coverage·time-to-critical-starvation, RQ3 폴백 전환 중단 시간·rekey p95, RQ4 재구성 정확도·오버헤드). 나머지는 탐색적 지표로 라벨링.
- 다중 비교 보정은 탐색적 지표에만 적용하고, 주 지표는 사전 지정으로 제한.

### 5.5 재현성·봉인

- 모든 실행은 `runlogs/<experiment>/<run_id>/`에 원시 JSONL·설정 스냅샷·seed·환경 매니페스트(OS, Python, `cryptography` 버전, 머신) 기록.
- 배치 완료 후 `paper/artifacts/`로 복사하고 `SHA256SUMS`·`manifest_sha256.json` 생성. 파생 표·그림은 스크립트로만 생성하며 손으로 고치지 않는다.
- 본 문서·README에는 M3 봉인 전까지 결과 수치를 쓰지 않는다(`TODO(measure)`).

---

## 6. 타깃 저널 (구독형 $0 SCIE Q2~Q3 기준)

| 순위 | 저널 | 출판사 | 지표(투고 전 재확인) | 비용 조건 | 적합성·비고 |
| --- | --- | --- | --- | --- | --- |
| **1** | Journal of Network and Systems Management (JNSM) | Springer | SCIE Q2 | 하이브리드 구독형(비OA) $0 | 네트워크·시스템 관리, 정책 기반 관리, 장애·가용성 운영 증거에 적합. PQC-HNDL v2 트랙과는 다른 원고이므로 중복 투고 아님 — 커버레터에 차이 명시 |
| **2** | Computer Standards & Interfaces (CSI) | Elsevier | SCIE Q2 | 구독형 $0 옵션 | ETSI GS QKD 014·FIPS 203 표준 인터페이스 적합성, 표준 기반 아키텍처·상호운용에 적합. 최근 다른 원고가 데스크 리젝트된 이력이 있어 표준·시스템 기여와 실측 데이터를 강조 |
| **3** | Telecommunication Systems | Springer | SCIE Q3~Q4 | 구독형 $0 | QKD/PQC 네트워크 아키텍처·성능평가 적합. 대안: Annals of Telecommunications(Springer, 구독형 $0), International Journal of Network Management(Wiley, 구독형 $0) |

- 투고 전략은 기존 원칙과 동일: **$0 SCIE 실적 우선**, Q1 집착 없이 체급에 맞는 Q2~Q3 선택. 모든 JCR 분기·APC/구독형 옵션은 투고 시점에 저널 공지로 재확인한다.
- 투고 패키지: title page(`Independent Researcher`, 단독 저자), blinded manuscript(저널 정책에 따름), cover letter(overlap statement 포함), highlights, supplementary(실험 프로토콜·SHA-256 매니페스트·재현 명령).

---

## 7. Overlap 경계 비교표 (심사자 대응용)

| 비교 축 | **COSE** (`qmigrate_poc`, `COSE-D-26-08410`) | **JNSM** (`open_insurance_pqc_hndl`) | **《IT와 법 연구》** (`open_pqc_legislation`) | `arXiv:2609.01121` | `arXiv:2604.05599` | `arXiv:2610.19039` | **본 논문** (`open_qkd_pqc_e2e`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 계층·범위 | 저장 계층(DB·HSM) **내부** 키 전환·운영 | 장기 보험 기록의 **저장 보존**(키 재래핑·파기) | 법·규제(입법·감독규정·고시) | 전송 터널(IPsec/IKEv2) 내부 | 다중 홉 QKD 네트워크 계층화 | 서베이·증명·오픈 문제 | **전송(QKD+PQC 터널) ↔ 저장(KMS/HSM·응용 키 작업) 교차 계층** |
| 핵심 문제 | 운영 중 DB·HSM 무중단 Dual-Read/Dual-Write, 롤백 안전 전환 | HNDL 위협, 보존기한 우선순위 재래핑, 온체인 crypto-shredding | PQC 전환 의무의 법적 공백 | KME 실패 시 터널 가용성(sentinel failover) | QKD 상실 시 fail-safe(중단) | 분류·증명·표준 현황 | **열화 상태의 저장 계층 전파·보안등급 태그·감사 / 등급별 QKD 풀 예약·격리** |
| 위협·보안 모델 | 운영 장애·롤백 안전성 | HNDL 수확 후 복호화, 키 파기 | 규제 준수 | QKD 인프라 가용성 | downgrade 방지, QKD 상실 | 광범위(증명·공유 인프라 O3 등) | QKD 링크·KME 가용성 장애 + HNDL 민감도 등급(정식 증명 아님 명시) |
| 방법·증거 | PostgreSQL 16 5회 반복·SHA-256 봉인, SoftHSM2 비교 | `cryptography` 벤치, 10,000건 합성 원장 시뮬, Foundry 가스 | 법령·문헌 분석 | 33 km 광섬유 테스트베드, StrongSwan 플러그인, 5개 구성 | 시뮬·랩 테스트베드, 100회 장애 | 문헌 서베이 | **ETSI GS QKD 014 시뮬레이터 장애 주입 + 하이브리드 브로커·터널·KMS 모델, 10-seed, SHA-256 봉인** |
| 핵심 지표 | TPS, p95 지연, RTO/RPO, 상태 전이 unreadable | 재래핑 µs, 노출일, makespan, 가스 | 법 조문·규율 체계 | 인증 103 ms vs 61 ms, rekey 25/37 ms, QKD +7 ms, 무중단 | 240–720 s(평균 548.42 s) 중단 | 오픈 문제 목록 | **상태 전파 지연, G2 QKD coverage, time-to-critical-starvation, 폴백 전환 중단, rekey/key-op p95, 감사 정확도·오버헤드** |
| 데이터·수치 | COSE 전용 데이터셋 | 합성 보험 원장 10,000건 | 없음(법령) | 광링크·플러그인 실측 | 테스트베드 실측 | 없음 | **신규 시뮬레이터 데이터셋만 사용. COSE 수치 일절 미재사용** |
| 겹침 판정 | 다른 계층·다른 시스템 | 다른 문제·다른 계층 | 다른 방법론 | 다른 범위(터널 내부) | 다른 범위(중단 정책) | 서베이(실증 없음) | **고유: Cross-Layer Coupling + Grade-Aware Pool Scheduling** |

**Salami slicing / 중복 심사 대응 Q&A (예상 질문)**

1. *"COSE(`qmigrate_poc`)와 같은 그룹의 salami slicing 아닌가?"*
   → 계층·시스템·문제·데이터·지표가 모두 다르다. COSE는 저장 계층 내부의 무중단 전환이고 QKD·전송 터널이 없다. 본 논문은 전송↔저장 교차 계층 정책과 등급별 QKD 풀 스케줄링이며, COSE의 PostgreSQL Dual-Read 수치·코드는 재사용하지 않고 새 시뮬레이터·새 데이터셋을 쓴다. 두 원고의 실험 프로토콜·핵심 지표가 겹치지 않음을 커버레터에 표로 명시한다.
2. *"`arXiv:2609.01121`과 무엇이 다른가?"*
   → 그 논문은 IPsec 터널 내부의 패킷 가용성(센티널 폴백)만 다룬다. 본 논문은 그 열화 상태를 저장 계층 KMS/HSM 키 작업·감사·보안등급 태그에 결합하고, 데이터 등급별 QKD 풀 예약·격리까지 측정한다. 측정 대상이 터널 내부가 아니라 교차 계층 전파와 저장 키 작업이다.
3. *"`arXiv:2604.05599`와 무엇이 다른가?"*
   → 그 논문은 다중 홉 QKD 네트워크에서 QKD 상실 시 fail-safe로 연결을 중단(240–720 s)한다. 본 논문은 PQC 자동 폴백을 전제로 그 폴백의 저장 계층 파급과 등급별 QKD 자원 배분을 다루며, 저장·KMS 계층이 없다는 점에서 범위가 다르다.
4. *"시뮬레이터 결과를 실제 QKD·운영에 일반화할 수 있나?"*
   → KME는 ETSI GS QKD 014 v1.1.1의 엔드포인트·데이터 형식을 그대로 구현하고, 장애 주입은 파라미터화돼 있다. 물리층·광링크·실장비 성능은 범위 밖으로 명시하고, 생성률·버퍼·지연 민감도 분석으로 한계를 정량화한다. 실측(암호 연산)과 시뮬레이션(네트워크·KME 지연)을 분리 표기한다.
5. *"PQC-only로 충분한데 QKD 왜 필요한가?"*
   → `arXiv:2610.19039` O8의 질문 그대로다. QKD는 격자 가정 붕괴에 대한 hedge이며, 희소 자원인 QKD 키를 데이터 수명·HNDL 민감도가 높은 작업에 예약 배분하는 정책이 hedge 가치를 높인다는 것을 비용·커버리지·가용성 트레이드오프로 측정한다.
6. *"ETSI GS QKD 014 표준을 얼마나 따르나?"*
   → `/status`(§5.2, §6.1), `/enc_keys`(§5.3, §6.2–6.3), `/dec_keys`(§5.4, §6.4), Error(§6.5), GET/POST, 400/401/503을 구현했고 `tests/test_qkd014_sim.py`로 검증한다. 표준 외 `/_sim` 관측·장애 주입은 실험용으로 네임스페이스를 분리했다.

---

## 8. 위협모형·타당도·한계 (Threats to Validity)

- **위협모형:** QKD 링크·KME 가용성 장애(링크 단절, KME 503/타임아웃, 키 풀 고갈, 부분 키 불일치/손실, 지연 스파이크)와 HNDL 민감도 등급. KMS/trusted relay 공유 인프라 위협(`2610.19039` O3)과 전체 키 전달 경로의 정식 증명(O2)은 **범위 밖**이며, 브로커가 키 재료를 감사 로그에 남기지 않고 `key_ID`를 KDF 문맥에 묶는 설계상 완화만 제시한다.
- **구성 타당도(construct):** KME 시뮬레이터는 물리층·광링크·검출기 부채널을 모델링하지 않는다. `key_rate_bps`·버퍼·지연은 시뮬레이션 파라미터이며 벤더 실측값이 아니다. QRNG는 CSPRNG로 모델링한다. ML-KEM 연산 시간은 소프트웨어(`cryptography`) 실측이고 HSM 가속 실측이 아니다. 이 항목들을 논문 표·문장에 그대로 명시한다.
- **내적 타당도(internal):** 타임아웃·스케줄링은 결정론적 시뮬레이션 시계로 이벤트 시각을 고정하고, 암호 연산 wall-clock과 네트워크/KME 시뮬레이션 시간을 분리 기록한다. 10 seeds paired 설계, 동일 머신·동일 백엔드, 실행 순서 무작위화. SoftHSM2 미설치 시 소프트웨어 저장소 대체를 숨기지 않고 `HSM_accepted=null`로 표기.
- **외적 타당도(external):** 합성 워크로드·G0/G1/G2 등급은 모델링 클래스이지 회사 데이터 분류가 아니다. 단일 KME 링크·단일 호스트 모델이며 다중 홉 trusted-node(예: `2604.05599` 범위)는 향후 과제다. 실제 보험사·금융사 시스템·데이터 사용 0%.
- **결론 타당도(conclusion):** RQ별 주 지표를 사전 지정하고, seed 쌍대 비교·CI·효과크기를 보고한다. 결과 수치는 봉인 데이터에서만 생성하며, 탐색적 지표는 명시적으로 라벨링한다. 측정 전 문서 수치 금지.

---

## 9. 마일스톤 및 다음 작업 (M0–M4)

| 마일스톤 | 내용 | 상태 |
| --- | --- | --- |
| **M0** (2026-12-21) | `DESIGN.md`, `README.md`, `src/qkd014_sim.py`(ETSI GS QKD 014 시뮬레이터+클라이언트+CLI), `tests/test_qkd014_sim.py` (25 passed), `requirements.txt`, `pytest.ini`, `.gitignore` | **완료** |
| **M1** | `src/hybrid_broker.py` (ML-KEM-768 + HKDF-SHA-256 + QKD 키 취득, KME 타임아웃, `key_ID` KDF 문맥 결합, 상태 이벤트, PQC-only 폴백), `src/tunnel_model.py` (handshake/rekey 상태 머신, `DEGRADED`/`RESTORED`), 단위 테스트(enc/dec 동일 키 결합, 503/고갈/타임아웃 시 폴백, 복구) | 예정 |
| **M2** | `src/policy_broker.py` (상태 머신, 이벤트 vs 폴링, P0–P3 등급별 예약 스케줄러, 해시 체인 감사), `src/kms_sync.py` (SQLite 메타데이터+선택 SoftHSM2 PKCS#11), `src/workload.py`, `src/run_experiment.py`(E1–E4 CLI, seed, JSONL), 통합 테스트 | 예정 |
| **M3** | `EXPERIMENT_PROTOCOL.md` 동결 → 파일럿 2 seeds → 전체 10-seed 실행(집 PC Windows) → `paper/artifacts/` SHA-256 봉인 → 표·그림 생성 → 결과 기술 | 예정 |
| **M4** | 영문 원고 초고 + title page(`Independent Researcher`, 단독 저자) + cover letter(overlap statement) + highlights + supplementary → 사용자 검토 후 저널 선택·최종 Submit(사용자가 클릭) | 예정 |

**집 PC OpenCode 이어하기 순서**
1. `README.md`의 Windows PowerShell 빠른 시작으로 `pytest -q` 통과 확인(현재 25 passed).
2. M1: `src/hybrid_broker.py`·`src/tunnel_model.py` + `tests/test_hybrid_broker.py`.
3. M2: 정책 브로커·등급 스케줄러·감사·KMS sync + 실험 러너.
4. M3: 프로토콜 동결(문턱 사전 등록) → 파일럿 → 10-seed → 봉인.
5. M4: 원고·패키지 작성.

---

## 10. 참고문헌 (검증 상태)

| # | 문헌 | 검증 상태 |
| --- | --- | --- |
| [1] | ETSI GS QKD 014 V1.1.1 (2019-02), *Quantum Key Distribution (QKD); Protocol and data format of REST-based key delivery API* | 웹 공개 PDF 발췌로 §5.2–5.4, §6.1–6.5 확인(엔드포인트·Status/Key/Error 필드) |
| [2] | ETSI GS QKD 004 (stateful key delivery) — `2610.19039`에서 인용 | 원문 서지정보 투고 전 재확인 |
| [3] | NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (2024-08) | 표준 번호 확인 |
| [4] | RFC 9370, *Multiple Key Exchanges in IKEv2* | `2609.01121` 인용 확인 |
| [5] | RFC 5869, *HKDF* | 표준 |
| [6] | Hernandez-Hernandez, Vista, Abreha, Bedhief, Koudia, *Sentinel-Based Failover for QKD-Augmented IPsec Tunnels*, arXiv:2609.01121 (2026-09-01), NetQSA 2026 @ IEEE ICNP 2026 | arXiv HTML·INSPIRE·arXiv TLDR로 제목·저자·수치(103/61 ms, +7 ms, 25/37 ms, 33 km, 2 s 타임아웃) 확인 |
| [7] | Spooren, Neuhold, Ramacher, Hühn, *PQC-Enhanced QKD Networks: A Layered Approach*, arXiv:2604.05599 (2026-04-06), IEEE QCNC 2026, DOI `10.1109/QCNC69040.2026.00060` | arXiv·QCNC 2026 accepted list·INSPIRE로 확인(240–720 s, 평균 548.42 s) |
| [8] | Alotaibi, Fetais, Al-Kuwari, *Combining Post-Quantum Cryptography and Quantum Key Distribution: Taxonomy, Constructions, Proofs, Standards, Deployments and Open Problems*, arXiv:2610.19039 (2026-10-13) | arXiv HTML로 Open Problems O1–O8(O7·O8 포함) 확인 |
| [9] | 보안뉴스 2026-12-21 「엑스게이트, QKD 연동 양자보안 VPN 실증 성공」, TTA 성적서 `TTA-26-04142` | 산업·표준 동향 인용(peer-reviewed 아님, 본 논문 실측 아님) |
| [10] | 내부 관련 원고(공개 참고문헌 아님; cover-letter overlap statement에만 기재): `qmigrate_poc`(COSE, `COSE-D-26-08410`), `open_insurance_pqc_hndl`(JNSM v2), `open_pqc_legislation`(《IT와 법 연구》) | 내부 트랙 대조용 |

> 투고 전 전체 저자 목록·페이지·DOI를 CrossRef/arXiv/출판사에서 재검증한다.

---

## 부록 A. 용어

| 용어 | 뜻 |
| --- | --- |
| QKD | Quantum Key Distribution, 양자키분배 |
| ETSI GS QKD 014 | KME–SAE 간 REST 기반 키 전달 API 표준(v1.1.1, 2019-02) |
| KME / SAE | Key Management Entity / Secure Application Entity. master SAE가 `enc_keys`, slave SAE가 `dec_keys` 호출 |
| QENC | Quantum Encryption (양자암호통신 장비), Layer 3 IPsec VPN에 QKD 키를 적용하는 역할 |
| QRNG | Quantum Random Number Generator, 양자난수생성기(본 프로토타입은 CSPRNG 모델링) |
| ML-KEM-768 | NIST FIPS 203 모듈 격자 기반 KEM |
| HNDL | Harvest Now, Decrypt Later (수확 후 복호화) |
| CBOM | Cryptography Bill of Materials, 암호 자산 목록 |
| rekey | 터널 세션 키·키 교환 주기적 갱신 |
| G0 / G1 / G2 | 일반 / 기록·배치 / HNDL-critical 합성 데이터 등급 |
| P0–P3 | FCFS QKD 우선 / 전체 PQC 폴백 / 등급 예약 / 등급 예약+격리 |
| C0–C3 | 독립 / 폴링 태그 / 이벤트 태그+감사 / 이벤트+격리 결합 모드 |
| 10-seed | 고정 seed 10개 반복, paired 비교, SHA-256 봉인 |
| p50/p95/p99 | 지연 분위수 |

## 부록 B. M0 시뮬레이터 구현 범위 체크리스트

- [x] `GET /api/v1/keys/{slave_SAE_ID}/status` — §6.1 Status 필드
- [x] `POST|GET /api/v1/keys/{slave_SAE_ID}/enc_keys` — §6.2 Key request(`number`, `size`, `additional_slave_SAE_IDs`, `extension_mandatory`, `extension_optional`), §6.3 Key container(`key_ID` UUID, base64 `key`)
- [x] `POST|GET /api/v1/keys/{master_SAE_ID}/dec_keys` — §6.4 Key IDs(`key_IDs`), GET `?key_ID=...`
- [x] Error 형식 `{"message": ..., "details": [...]}` (§6.5), 400/401/503(+405/404는 시뮬레이터 편의)
- [x] 키 생성률(`key_rate_bps`), 버퍼 용량(`max_key_count`), 고갈 시 503(요청 원자적 거절), 재충전
- [x] 장애 주입: `link_down`(생성 중단, 버퍼 키는 전달 가능), `kme_outage`(전 API 503·생성 중단), `key_exhaustion`(exhaust), `partial_key_loss`(key_ids/lose_issued_fraction), `drop_pool_fraction`, `key_rate_bps` 변경, `latency_ms/jitter_ms`
- [x] 결정론적 시뮬레이션 시계 `advance(dt)` + HTTP 서버 실시간 pump(`start_refill_pump`)
- [x] 관측: `GET /_sim/metrics`, `POST /_sim/fault`, `POST /_sim/advance` (표준 네임스페이스와 분리)
- [x] 선택 정적 bearer 토큰(시뮬레이터 편의; 표준 인증 메커니즘 아님), 역할(master/slave) 검사
- [x] stdlib 클라이언트 `KME014Client`, CLI `python src/qkd014_sim.py`
- [x] 테스트 25개 통과: 상태 필드, enc/dec 왕복·재전송 거절·원자성, 생성률/고갈/용량, link down/outage, 키 손실/풀 drop/exhaust, 400/401/404/405, 인증·역할, 동시성, 실시간 pump, 지연 주입
- [ ] (M1+) ML-KEM-768 결합·터널 모델·정책 브로커·KMS sync·감사 체인·실험 러너
