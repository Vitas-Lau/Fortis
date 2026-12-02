# Stage 3 — Enhancements 4 & 5: Unified Benchmark Pipeline, CI/CD and Metrics Library

**Implemented:** 2026-12-02 · Fortis · Python 3.13 · Windows 11
**Baseline:** 332 offline tests passing; verified artifacts scattered across
`evaluation/` with no single reproducible entry point and no CI guard.

---

## What was built

### 1. `evaluation/metrics.py` — formal metrics library

Pure functions, type hints, no I/O, and defined behaviour on every empty/zero
case. Edge cases are pinned by test rather than left to caller discipline.

| function | behaviour on edge cases |
|---|---|
| `retrieval_recall_at_k` | `None` when nothing is expected (excluded from means, not scored 0); `0.0` when `k <= 0` |
| `citation_groundedness_rate` | `1.0` when a reply cites nothing |
| `aggregate_groundedness` | macro mean **and** micro pooled ratio |
| `hallucination_rate_by_class` | defective-reply rate + per-class counts, all five classes always present |
| `ioc_prf1` | all `1.0` when both sets are empty |
| `latency_percentiles` | `p50`/`p95` by linear interpolation; `{count: 0, ...}` when empty |

`p50`/`p95` verified equal to `numpy.percentile` on several vectors (including a
single value and a 100-element range) in both the test suite and manually.

Macro vs micro is reported separately on purpose: quoting only one can flatter a
system that answers many trivial questions and fails on a few citation-dense ones.

### 2. `evaluation/run_benchmark.py` — unified harness

```
python evaluation/run_benchmark.py --mode offline [--embedding-backend hash-stub]
python evaluation/run_benchmark.py --mode compile
python evaluation/run_benchmark.py --mode live
```

Persistence is always isolated: `FORTIS_DATA_DIR` points at a temp dir removed in
`finally`, so the user's real engagements are never touched. `live` additionally
pins `FORTIS_MODEL_PATH` and aborts on a stub reply rather than grading nothing.

- **offline** (zero LLM): HK retrieval ablation → IOC/KEV classification →
  verifier accuracy, writing `results/offline_benchmark.{json,csv}`.
- **compile** (zero inference): reads the verified artifacts and writes
  `results/before_vs_after_summary.{json,csv}` plus three 300-DPI charts.
- **live**: four probes on one headless server, removing Stage 2's Desktop-vs-server
  latency confound.

### 3. `.github/workflows/ci.yml`

`offline-regression` on `ubuntu-latest`, Python 3.13, pip cache keyed on
`requirements-dev.txt`, `EMBEDDING_BACKEND=hash-stub`. Runs pytest then
`--mode offline`, prints the CSV, uploads the artifacts. `llama-cpp-python` is
deliberately absent — `conftest.py` stubs the LLM and its wheels are heavy and
platform-specific.

Validated with `yaml.safe_load`: 7 steps, both triggers, correct runner and Python
version.

### 4. Code-review cleanups

- `core/citation_verifier.py`: the duplicated `elif wants_2025 / elif wants_2021`
  pair in the OWASP branch collapsed into one `requested` variable. Behaviour is
  identical (both paths produced the same defect record), and the full 41-test
  verifier suite still passes unchanged.
- `core/reports/threat_intel_section.py`: `ioc_line()` now uses (singular, plural)
  pairs. Previously `{'cves': 1}` rendered **"1 CVEs"** and `{'hashes': 1}`
  rendered **"1 hashs"**. Now: `1 CVE`, `2 CVEs`, `1 hash`, `3 hashes`,
  `1 IPv4 address`, `5 IPv4 addresses`.

---

## Verification results

### 1. Test suite — PASS

```
EMBEDDING_BACKEND=hash-stub ./.venv/Scripts/python.exe -m pytest desktop/tests/ -q --basetemp=.pytest-tmp
=> 373 passed, 2 warnings in 79.36s
```

332 pre-existing + **41 new** in `desktop/tests/test_benchmark_harness.py`.
Zero failures.

### 2. Offline benchmark — real `BAAI/bge-small-en-v1.5`

| metric | value |
|---|---|
| HK Recall@4 (routing OFF) | 0.6111 |
| HK Recall@4 (routing ON) | 0.6389 |
| HK Recall@8 (routing OFF) | 0.6852 |
| HK Recall@8 (routing ON) | 0.6944 |
| IOC macro F1 | **1.000** |
| KEV classification accuracy | **1.000** (positive + negative controls) |
| Verifier defect-class recall | **1.000** |
| Verifier clean false-positive rate | **0.000** |
| KEV catalog | 2026.11.27, 1808 entries |

The HK figures match Enhancement 1's independently produced
`hk_retrieval_ablation.json` exactly, which is the cross-check that the harness
measures the production retrieval path rather than a parallel implementation.

### 3. Before vs After summary

Genuine Stage 2 → Stage 3 comparisons only:

| metric | Stage 2 | Stage 3 |
|---|---|---|
| HK framework corpora shipped | 0 | 2 |
| HK controls in corpus | 0 | 105 |
| HK Recall@4 (routing ON) | 0 (no corpus) | 0.6389 |
| KEV classification accuracy | 0.0 | 1.0 |
| Ungrounded KEV assertions | 4 | 0 |
| Offline KEV catalog entries | 0 | 1808 |
| P01 valid S17/G3 citations | 0 | 2 |

Verifier effect, measured on the same reply (paired):

| mode | groundedness macro | total defects | added latency p50 |
|---|---|---|---|
| off | 0.3714 | 20 | 0.00 s |
| annotate | 0.3714 | 20 | 0.02 s |
| repair | **0.7083** | **7** | **63.07 s** |

Stage 2 latency context: chat p50 54.39 s, p95 68.58 s.

### 4. Charts — 3 PNGs at 300 DPI, visually verified

| chart | size | content |
|---|---|---|
| `chart1_before_vs_after_capability.png` | 157 KB | two panels: Stage 2→3 (HK 0→0.64, KEV 0→1.00) and verifier effect on the same reply (P02_v2 0.21→0.88, T02 0.50→0.75, T09 0.40→0.50) |
| `chart2_verifier_paired_tradeoff.png` | 104 KB | defects per mode (7/7/1, 7/7/2, 6/6/4) and added latency (0/0.1/66.7, 0/0/35.2, 0/0/63.1) |
| `chart3_hk_retrieval_ablation.png` | 77 KB | Recall@4 0.611 vs 0.639, Recall@8 0.685 vs 0.694 |

All three were inspected visually: labels readable, no overlap, no clipping.

### 5. CI workflow

`yaml.safe_load` parses cleanly; name `CI`, triggers `push` + `pull_request`,
runner `ubuntu-latest`, Python `3.13`, 7 steps as specified.

---

## Two defects found and fixed during this pass

Both were in my own new code, caught before the numbers were reported:

1. **Routing-ON silently scored 0 recall on questions naming no framework.**
   `HK13`, `HK15`, `HK18` mention no instrument, so `detect_requested_frameworks`
   returned `[]` and my `retrieve()` returned an empty list instead of falling
   through to the general pass. That depressed ON@4 to 0.5093 against a true
   0.6389 — i.e. it would have inverted Enhancement 1's conclusion. Fixed by
   mirroring production: no targets → one general pass. After the fix the harness
   reproduces the historical artifact to four decimal places.

2. **Chart 1 originally plotted fabricated `0.0` baselines.** I had set "Stage 2
   baseline = 0.0" for P02_v2/T02/T09 groundedness, but Stage 2 never measured
   those in that form — the 0.0 was an invention that would have made the
   improvement look larger than it is. The chart is now two panels: a genuine
   Stage 2→3 comparison (HK, KEV) and a genuine same-reply pre/post comparison
   (the three probes). The CSV row for Stage 2's 7/8 defective rate likewise no
   longer carries a Stage 3 number from a different sample.

A third, smaller issue: `compile` originally took HK recall from whatever
`offline_benchmark.json` contained, including hash-stub runs whose pseudo-random
vectors still produce plausible-looking scores. It now prefers a
`sentence-transformers` artifact and records `hk_embedding_source` so the
provenance is visible.

---

## Honest limitations

- **`--mode live` was not executed.** The brief scoped verification to offline +
  compile, and the four probes are already measured in Enhancements 1–3. The CLI
  path, model pinning and stub guard are unit-tested, but the live mode itself is
  unexercised this pass and should be run once before citing it.
- **`repair` costs ~63 s p50** added latency. The benchmark makes that explicit;
  it is not a free improvement, and `annotate` still changes no score.
- **Even post-repair, all 3 probes retain at least one defect** (1, 2, 4). The
  groundedness macro rises 0.3714 → 0.7083, not to 1.0.
- **HK Recall@4 remains 0.64**, not high. Routing adds only +0.028 at k=4. The
  verifier and the benchmark tell the truth about a modest retrieval result.
- **The verifier can only check the shipped corpora**, so a real ATT&CK
  sub-technique such as `T1021.004` is still flagged. "Flagged" means
  "unverifiable here", not "wrong in the world".
- **Single-sample probes.** The three ablation tests are one generation each; the
  defect counts are exact for those replies but are not rates.

---

## Files

| file | change |
|---|---|
| `evaluation/metrics.py` | **new** — metrics library |
| `evaluation/run_benchmark.py` | **new** — unified offline/compile/live harness |
| `desktop/tests/test_benchmark_harness.py` | **new** — 41 offline tests |
| `.github/workflows/ci.yml` | **new** — offline regression job |
| `evaluation/results/offline_benchmark.{json,csv}` | offline results (real embeddings) |
| `evaluation/results/before_vs_after_summary.{json,csv}` | compiled comparison |
| `evaluation/results/chart{1,2,3}_*.png` | 300-DPI charts |
| `core/citation_verifier.py` | duplicated OWASP branch collapsed |
| `core/reports/threat_intel_section.py` | singular/plural fix |

Port 8757 released, `.env` untouched, pytest temp dirs and harness temp data dirs
removed. Ready for a focused commit.
