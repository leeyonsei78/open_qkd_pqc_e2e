# M1 Benchmark Runbook — Windows 11 (PowerShell)

Repository: `C:\work\open_qkd_pqc_e2e` · Branch: `exp/m1-qkd-pqc-bench`

Scope: simulated ETSI GS QKD 014 KME (`src/qkd014_sim.py`, localhost HTTP/JSON)
+ software ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM. This is CPU-only software
measurement, **not** physical QKD hardware, HSM, or WAN measurement.

---

## 1. Checkout the M1 branch

```powershell
cd C:\work\open_qkd_pqc_e2e
git fetch origin
git checkout exp/m1-qkd-pqc-bench
git pull --ff-only origin exp/m1-qkd-pqc-bench
git log -1 --oneline
```

If a previous local branch blocks checkout, check `git status` first and keep
any local work before switching.

## 2. Environment and tests

```powershell
if (-not (Test-Path .venv)) {
    python -m venv .venv
}
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -r requirements.txt
python -m pytest
```

Expected: `63 passed` (25 existing M0 tests + 38 M1 tests).

If PowerShell blocks `Activate.ps1`, run this once in the same window:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## 3. Smoke run twice and compare deterministic SHA-256

```powershell
python scripts\run_m1_bench.py --profile smoke --out runlogs\m1_smoke_a --seed 20261231
python scripts\run_m1_bench.py --profile smoke --out runlogs\m1_smoke_b --seed 20261231
(Get-FileHash runlogs\m1_smoke_a\m1_deterministic.json -Algorithm SHA256).Hash
(Get-FileHash runlogs\m1_smoke_b\m1_deterministic.json -Algorithm SHA256).Hash
```

The two hash lines must be identical. Smoke expected checks:
`deterministic invariants: 32/32; fault: 13/13; tamper: 38/38; all_passed=True`.

## 4. Full benchmark

```powershell
python scripts\run_m1_bench.py --profile full --out paper\artifacts\m1_windows_full --seed 20261231
```

Defaults for `--profile full`: payload sizes `256,1024,16384,65536,1048576`
bytes, `50` repeats, QKD simulated REST latency `0,1,5,20,50` ms per standard
request (`enc_keys` / `dec_keys`). Expect a few minutes: the QKD cells include
about 76 seconds of intentional server-side sleep at 2 requests per envelope,
plus local compute.

Outputs in `paper\artifacts\m1_windows_full\`:

- `m1_raw.json` — provenance and measured wall-clock results
- `m1_deterministic.json` — deterministic checks (no wall-clock timings)
- `m1_report.md` — comparison tables
- `SHA256SUMS_m1.txt` — SHA-256 for the three files above

Verify the sealed checksums:

```powershell
Get-Content paper\artifacts\m1_windows_full\SHA256SUMS_m1.txt
python -c "import hashlib, pathlib; d = pathlib.Path(r'paper\artifacts\m1_windows_full'); lines = (d / 'SHA256SUMS_m1.txt').read_text(encoding='utf-8').splitlines(); [print(('OK   ' if hashlib.sha256((d / line.split('  ', 1)[1]).read_bytes()).hexdigest() == line.split('  ', 1)[0] else 'FAIL '), line.split('  ', 1)[1]) for line in lines]"
```

## 5. Commit and push the results

`runlogs\` is git-ignored; `paper\artifacts\m1_windows_full\` is tracked.

```powershell
git status --short
git add paper\artifacts\m1_windows_full
git commit -m "exp(m1): Windows 11 full benchmark run"
git push origin exp/m1-qkd-pqc-bench
```

Do not switch to or push `main`. Only `exp/m1-qkd-pqc-bench` is used.

## Useful options

- `--kem-backend auto|cryptography|kyber-py` — default `auto` uses native
  `cryptography` ML-KEM-768 when available and falls back to pure-Python
  `kyber-py`.
- `--payload-sizes 1024,65536` / `--repeats 5` / `--qkd-latencies-ms 0,5` —
  override profile defaults for quick checks.
- `--out` — output directory (default `runlogs\m1_<profile>`).
