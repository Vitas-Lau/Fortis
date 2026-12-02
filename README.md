<img width="410" height="153" alt="ChatGPT Image Sep 21, 2026, 07_58_18 AM" src="https://github.com/user-attachments/assets/8c417fd3-1622-4879-a2e4-f0bfe9040d3e" />



# Fortis - Enhanced Local AI Cybersecurity Advisor (COMP3010 CW2)

> **Coursework Deliverables & Repository Links**
> - **Forked Public Repository:** [Vitas-Lau/Fortis](https://github.com/Vitas-Lau/Fortis) (forked from [kenobicjj/Fortis](https://github.com/kenobicjj/Fortis))
> - **Technical Report:** `./report.pdf` *(10-section technical report + 500-word AI Engineering Reflection + AI Declaration; to be added upon final report submission)*
> - **Demonstration Video (<=10 min):** `YouTube link to be embedded upon video upload`
> - **Deployment & Troubleshooting Log:** [docs/troubleshooting\_log.md](https://www.google.com/search?q=.%2Fdocs%2Ftroubleshooting_log.md)
> - **AI Usage Transparency & Evidence Portfolio:** [docs/ai\_evidence/README.md](https://www.google.com/search?q=.%2Fdocs%2Fai_evidence%2FREADME.md)
> - **CI/CD Offline Regression:** [.github/workflows/ci.yml](https://www.google.com/search?q=.%2F.github%2Fworkflows%2Fci.yml) *(373 offline tests + automated offline benchmark on Python 3.13)*

A fully local, air-gap-capable cybersecurity advisory **desktop and headless server application** forked from [kenobicjj/Fortis](https://github.com/kenobicjj/Fortis) and systematically hardened, benchmarked, and enhanced for modern Security Operations Centre (SOC) and GRC workflows.

Upload any document (policy, firewall config, IAM policy, source code, SOC alert log) to receive structured security findings mapped to **14 security frameworks** (including Hong Kong DPO S17 & G3), deterministic offline **IOC / CISA KEV / MITRE ATT&CK** enrichment, **post-generation citation & grounding verification**, and consultant-grade **DOCX / PPTX / PDF** reports. All runtime data and inference stay strictly on the local machine (`%APPDATA%\Fortis` on Windows, `~/.local/share/Fortis` elsewhere).

---

## Summary of Enhancements (Stage 1 - Stage 3)

| Stage / Category | What Was Built & Verified | Key Measured Result |
|---|---|---|
| **Stage 1 - Deployment & Hardening** | Fixed Python 3.11-3.14 wheel bounds (`setup.ps1`/`setup.sh`), PowerShell `Invoke-Native` & exit-code handling, capability-based `llama_supports_gpu_offload()` CUDA marker verification, `conftest.py` test isolation, `--basetemp` ACL fix, and `requirements-lock.txt` (135 pins). | **239/239** baseline offline tests passing; verified GPU full offload (`llama-cpp-python 0.4.8+cu124`, `Qwen3.5-4B-Q4_K_M.gguf`, 2.74 GB). |
| **Stage 2 - Baseline Validation** | Automated 19-row baseline benchmark across official lab docs, `RAG_LEVEL` (`basic`/`standard`/`full`), and HK/SOC probes (`evaluation/baseline_results.csv`, `evaluation/step2_3_weakness_inventory.md`). | Exposed **8/10** total chat tests (7/8 in Step 2.1) with citation/grounding defects, **0/12** HK coverage, and **4** fabricated KEV claims. |
| **Enhancement 1 - Original Dataset** | Added verified Hong Kong DPO [S17 v8.2](https://www.govcert.gov.hk/doc/S17_EN.pdf) (47 controls) & [G3 v10.2](https://www.govcert.gov.hk/doc/G3_EN.pdf) (58 controls) corpora, UTF-8 loader fix, framework intent routing in `core/rag.py`, and 20-question HK SOC/GRC benchmark. | HK corpora: **0 -> 2 (105 controls)**; HK Recall@4 **0.611 -> 0.639**, Recall@8 **0.685 -> 0.694**; P01 gap closed (2 real clauses, 0 invented). |
| **Enhancement 2 - Security Enhancement** | Built `core/threat_enrichment.py` with deterministic regex IOC extraction (CVE, public/private/reserved IPv4, domain, URL, MD5/SHA1/SHA256), real **1,808-entry offline CISA KEV snapshot** (`2026.11.27`), validated ATT&CK mappings, and shared PDF/DOCX/PPTX report section. | IOC macro F1 = **1.000**; KEV accuracy **0/4 -> 4/4** (including verified non-KEV negative controls); ungrounded live-lookup claims **4 -> 0**. |
| **Enhancement 3 - Innovation Enhancement** | Built `core/citation_verifier.py` (6 defect classes: `withdrawn_id`, `invented_id`, `mislabelled_title`, `wrong_edition`, `ungrounded_kev`, HK clauses) with 3 modes (`off` \| `annotate` \| `repair`) wired across chat, streaming, orchestration, and `SecurityReport`. | Detector recall **1.000**, clean FP **0.000**; paired ablation (`off` -> `repair`): groundedness **0.371 -> 0.708**, defects **20 -> 7**, all 7 invented ATT&CK sub-techniques in `P02_v2` eliminated (`+0.02s` p50 annotate vs `+63.1s` p50 repair). |
| **Enhancements 4 & 5 - Harness, Metrics & CI** | Built `evaluation/metrics.py` (Recall@K, macro/micro Groundedness, per-class Hallucination, IOC P/R/F1, P50/P95 Latency), unified isolated `evaluation/run_benchmark.py` (`offline`/`compile`/`live`), 300-DPI charts, and `.github/workflows/ci.yml`. | **373 passed** offline tests (0 failures); reproducible CSV/JSON/PNG outputs under `evaluation/results/`. |

---

## Quick Start

Requires **Python 3.11 - 3.14** (verified on **Python 3.13.17 / Windows 11**; the setup scripts enforce the wheel-compatible window).

```powershell
# Windows (Desktop window)
powershell -ExecutionPolicy Bypass -File setup.ps1
```

```bash
# macOS / Linux
bash setup.sh
```

```bash
# Headless / server mode (same UI at http://127.0.0.1:8757)
python -m server.app --port 8757
```

Then in the app: open **Model** settings -> pick an open-weight GGUF tier (default **Qwen3.5 4B**, 2.74 GB on disk, one-time download) -> **+ New engagement** -> attach a document -> select an analyst persona (**General / GRC / Code / OSINT-CTI**) -> chat or run `/report pdf`.

### Verified Environment

Verified on **Python 3.13.17 / Windows 11** (Benchmark GPU: **NVIDIA GeForce GTX 1660 Ti with Max-Q Design, 6 GB VRAM**, `llama-cpp-python 0.4.8+cu124`) with **373 offline tests passing**:

| Package | Version | Package | Version |
|---|---|---|---|
| fastapi | 0.165.0 | chromadb | 1.5.9 |
| sentence-transformers | 6.3.0 | torch | 2.15.0 |
| pymupdf | 2.1 | matplotlib | 3.11.2 |
| pywebview | 6.2.1 | pytest | 9.2.0 |

`requirements-lock.txt` freezes the full 135-package set from the verified environment; `requirements.txt` retains flexible ranges for development.

**GPU Offload:** CUDA wheels (`cu124`) link against the **CUDA 12 runtime** (`cublas64_12.dll` / `cudart64_12.dll`), which an NVIDIA driver alone does not bundle. `setup.ps1` and `setup.sh` verify real offload via `llama_cpp.llama_supports_gpu_offload()` before writing `.llama-cuda-ok`, and automatically fall back to the CPU wheel when the runtime is absent.

---

## Reproducing Tests, Benchmarks & Charts

All commands below use isolated temporary directories and **never modify** your real `%APPDATA%\Fortis` data:

```powershell
# 1. Run full offline regression suite (373 tests, no GPU/model required)
$env:EMBEDDING_BACKEND = "hash-stub"
.\.venv\Scripts\python.exe -m pytest desktop\tests\ -q --basetemp .pytest-tmp

# 2. Run unified offline benchmark (real bge-small-en-v1.5 embeddings; add --embedding-backend hash-stub for fast CI)
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --mode offline

# 3. Compile Before-vs-After summary tables and regenerate all 300-DPI charts
.\.venv\Scripts\python.exe evaluation\run_benchmark.py --mode compile

# 4. Inspect or refresh the offline CISA KEV snapshot (explicit CLI only; runtime stays 100% offline)
.\.venv\Scripts\python.exe -m core.threat_enrichment --status
.\.venv\Scripts\python.exe -m core.threat_enrichment --update-kev
```

### Configuration Flags

| Environment Variable | Default | Purpose |
|---|---|---|
| `RAG_LEVEL` | `standard` | `basic` (dense) \| `standard` (+BM25/RRF) \| `full` (+condensation/rerank) |
| `FORTIS_CITATION_VERIFIER` | `annotate` | `off` \| `annotate` (deterministic footer, ~0.02s) \| `repair` (1 constrained LLM self-correction pass) |
| `FORTIS_DATA_DIR` | `%APPDATA%\Fortis` | Override persistent data root (used by benchmark harness for clean isolation) |
| `FORTIS_LLM_BACKEND` | `auto` | `llama` \| `stub` \| `auto` |

---

## Repository Layout

```text
Fortis/
|-- .github/workflows/ci.yml         # GitHub Actions CI (373 tests + offline benchmark)
|-- setup.ps1 / setup.sh             # Hardened one-command setup + launch scripts
|-- requirements.txt / -dev / -lock  # Runtime, test, and verified 135-package lockfile
|-- core/
|   |-- frameworks/                  # 14 frameworks (incl. hk_dpo_s17.json, hk_dpo_g3.json)
|   |   |-- cisa_kev_cache.json      # Offline official CISA KEV snapshot (1,808 entries)
|   |   `-- kev_attack_map.json      # Validated CVE/CWE -> MITRE ATT&CK map
|   |-- threat_enrichment.py         # Deterministic IOC extraction + offline KEV/ATT&CK enrichment
|   |-- citation_verifier.py         # 6-class citation audit + 3-mode verification/repair agent
|   |-- rag.py / analysis.py         # Framework intent routing + report enrichment/audit wiring
|   `-- reports/                     # DOCX/PPTX/PDF renderers + shared threat_intel_section.py
|-- engine/                          # In-process llama.cpp runtime (open-weight GGUF tiers)
|-- server/                          # FastAPI app, orchestration.py, static chat UI
|-- desktop/
|   |-- app.py                       # pywebview launcher
|   `-- tests/                       # 373 offline integration & enhancement unit tests
|-- evaluation/
|   |-- metrics.py                   # Formal metrics library (Recall@K, Groundedness, F1, P50/P95)
|   |-- run_benchmark.py             # Unified isolated harness (offline / compile / live)
|   |-- datasets/                    # hk_soc_benchmark.json (20 HK SOC/GRC questions)
|   |-- results/                     # Compiled CSV/JSON tables + 300-DPI Matplotlib PNG charts
|   `-- step3_*_report.md            # Stage 2 & Stage 3 empirical verification reports
|-- docs/
|   |-- troubleshooting_log.md       # Empirical deployment & bug-fix audit log (BUG-01..05, R1..R4)
|   `-- ai_evidence/                 # AI usage transparency & evidence portfolio (V2 Table 11)
`-- training/                        # Workshop guides, labs 1-5, and sample lab documents
```

*(Note: `report.pdf` will be added to the repository root upon final submission.)*

---

## AI Usage Transparency

In accordance with COMP3010 CW2 V2 (Partnered Work `P1` and Table 11), this project clearly separates **runtime system inference** (100% local open-weight `Qwen3.5-4B-Q4_K_M.gguf` via `llama-cpp-python 0.4.8+cu124` and open-source `BAAI/bge-small-en-v1.5`) from **development assistance** (**Hermes Agent** calling the hosted **DeepSeek 4.1 Flash provider API**). Full auditable records are documented in [docs/ai\_evidence/README.md](https://github.com/Vitas-Lau/Fortis/tree/main/docs/ai_evidence/README.md).