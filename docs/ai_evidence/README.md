# AI Usage Transparency & Evidence Portfolio (`docs/ai_evidence/`)

This directory provides a transparent, auditable record of all AI tools and models used across the **COMP3010 Coursework 2 (V2)** lifecycle in [Vitas-Lau/Fortis](https://github.com/Vitas-Lau/Fortis) (forked from [kenobicjj/Fortis](https://github.com/kenobicjj/Fortis)), fulfilling the transparency and burden-of-proof expectations under **Partnered Work (`P1`)** and **Table 11**.

To maintain strict academic integrity, this record explicitly distinguishes between:
1. **Fortis Runtime System AI (100% Local Open-Weight / Open-Source)** - runs completely offline inside Fortis with zero external API calls.
2. **Development & Engineering Assistant (Hosted Provider API)** - **Hermes Agent** (open-source agent harness) configured to call the hosted **DeepSeek 4.1 Flash provider API** (not a locally hosted open-weight model).

> **Security & Privacy Note:** All screenshots and exported configuration files added to this folder have API keys, billing tokens, and personal credentials redacted prior to committing to the public repository.

---

## 1. Inventory of AI Tools & Models Used

| Layer / Role | Tool / Framework | Model / Endpoint | Deployment & License Type | Planned / Archived Evidence |
|---|---|---|---|---|
| **Runtime System LLM (Fortis)** | `llama-cpp-python 0.4.8+cu124` (in-process local inference; upgraded from Stage 1 CPU wheel `0.3.36`) | `Qwen3.5-4B-Q4_K_M.gguf` (2.74 GB on disk) | **Local open-weight model** (100% offline, zero cloud calls) | `evaluation/step2_1_preflight.json` (present); `01_fortis_local_model_preflight.png` *(pending capture)* |
| **Runtime Embedding Model (Fortis)** | `sentence-transformers 6.3.0` | `BAAI/bge-small-en-v1.5` | **Local open-source model** (MIT license, CPU) | `evaluation/results/offline_benchmark.json` (present); `02_fortis_rag_config_and_offline_bench.png` *(pending capture)* |
| **Engineering & Coding Assistant** | **Hermes Agent** (open-source agent harness) | **DeepSeek 4.1 Flash** (via provider API) | **Hosted provider API** *(not a local open-weight model; pay-as-you-go / provider API)* | `03_hermes_api_config_redacted.png`, `04_hermes_dev_session.png` *(pending capture)* |
| **Artefact Generation (Report & Video)** | Human-authored prose + deterministic `matplotlib` charts (`run_benchmark.py --mode compile`) | Charts generated purely by Python; prose written and verified by author | Deterministic code + human authorship *(update here if any AI editing tool is used for the final report)* | `evaluation/results/chart1..3_*.png` (present); `05_artefact_generation_evidence.png` *(pending capture)* |

---

## 2. Evidence Mapping to CW2 V2 Rubric (Table 11)

| V2 Assessment Category (Weight) | Actual AI Usage (Disclosed Transparently) | Human Verification & Quality Control | Supporting Files |
|---|---|---|---|
| **Platform Deployment & Validation (20%)** | Used Hermes + hosted DeepSeek 4.1 Flash API for troubleshooting diagnosis and PowerShell/Bash script iteration; all tests executed locally. | Empirically verified every hypothesis on Windows 11 (Python 3.13.17; Stage 2/3 benchmark GPU: **NVIDIA GeForce GTX 1660 Ti with Max-Q Design, 6 GB VRAM**, `llama-cpp-python 0.4.8+cu124`); disproved static AI misconceptions about Python 3.14 wheels and `matplotlib>=3.11.2`; achieved **239/239** baseline tests. | `docs/troubleshooting_log.md` (present); `01_fortis_local_model_preflight.png` *(pending)* |
| **Technical Evaluation & Analysis (20%)** | All Fortis benchmark inferences ran on local open-weight `Qwen3.5-4B-Q4_K_M.gguf` + `BAAI/bge-small-en-v1.5`; Hermes + hosted DeepSeek 4.1 Flash API assisted with evaluation harness scripts (`run_step2_*.py`, `metrics.py`, `run_benchmark.py`). | Independently audited every script, CSV (`8/10` total Stage 2 chat tests defective; `7/8` in Step 2.1), and chart; caught and fixed the unpaired ablation confound, `retrieve()` routing fallback bug, and fabricated `0.0` chart baseline before finalizing results. | `evaluation/results/before_vs_after_summary.csv` (present); `02_fortis_rag_config_and_offline_bench.png`, `04_hermes_dev_session.png` *(pending)* |
| **Enhancements, Innovation & Originality (30%)** | Used Hermes + hosted DeepSeek 4.1 Flash API to assist in coding HK S17/G3 corpora, `core/threat_enrichment.py`, `core/citation_verifier.py`, and 134 new unit tests. | Verified all 105 S17/G3 clause IDs against official April 2025 PDFs; fetched 1,808 real CISA KEV records from `cisa.gov`; fixed RFC 5737 IPv4 & `.example` TLD extraction bugs; verified **373/373** tests passing. | `evaluation/step3_*_report.md` (present); `03_hermes_api_config_redacted.png`, `04_hermes_dev_session.png`, `06_github_actions_ci_green.png` *(pending)* |
| **Professional Engineering Practice (20%)** | Charts generated deterministically by `matplotlib` (`run_benchmark.py --mode compile`); report, README, and video script authored and verified by the student. | Cross-checked all figures in documentation against `before_vs_after_summary.csv` and local environment probes; ensured original wording compliant with University of Plymouth referencing & Turnitin standards. | `evaluation/results/chart1..3_*.png` (present); `05_artefact_generation_evidence.png`, `06_github_actions_ci_green.png` *(pending)* |
| **AI Engineering Reflection (10%)** | Critically reflects on both local open-weight model limitations (`Qwen3.5-4B` citation/ATT&CK hallucinations) and hosted API assistant errors (unpaired ablation flaw, `retrieve()` fallback bug, fabricated `0.0` chart baseline, and README fact-check catches). | Demonstrates transparent disclosure of the boundary between local open-weight runtime AI and hosted provider API development assistance. | `docs/troubleshooting_log.md`, `evaluation/step3_*_report.md` (present) |

---

## 3. Evidence Files Checklist (Capture & Commit Before Final Submission)

Once each redacted screenshot is saved into `docs/ai_evidence/`, check off the item and remove the *(pending capture)* notes in Sections 1-2 above:

- [ ] `01_fortis_local_model_preflight.png` - Fortis **Model** picker showing local `Qwen3.5-4B-Q4_K_M.gguf` (2.74 GB) and `/health` returning `status: ok`.
- [ ] `02_fortis_rag_config_and_offline_bench.png` - Terminal output of `python evaluation/run_benchmark.py --mode offline` (`BAAI/bge-small-en-v1.5`) and `pytest` passing **373 passed**.
- [ ] `03_hermes_api_config_redacted.png` - Redacted screenshot of Hermes Agent showing the **DeepSeek 4.1 Flash** provider API configuration *(API key masked)*.
- [ ] `04_hermes_dev_session.png` - Representative Hermes + DeepSeek 4.1 Flash development & debugging session screenshot.
- [ ] `05_artefact_generation_evidence.png` - Evidence of deterministic chart generation and documentation verification workflow.
- [ ] `06_github_actions_ci_green.png` - Screenshot of the green **GitHub Actions CI** run on [Vitas-Lau/Fortis](https://github.com/Vitas-Lau/Fortis).
