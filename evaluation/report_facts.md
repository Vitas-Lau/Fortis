# Ground Truth Fact Sheet (COMP3010 CW2 V2)

| # | claim | exact value | source file | line or short quote |
|---|---|---|---|---|
| 1 | Baseline offline tests passing count | 239 | docs/troubleshooting_log.md | Line 166: `239 passed, exit 0, log written` |
| 2 | Baseline offline tests passing count (evaluation context) | 239 passed | evaluation/step2_3_weakness_inventory.md | Line 19: `239 passed, 0 accuracy tests` |
| 3 | Stage 3 Enhancement 1 test count | 269 passed | evaluation/step3_hk_enhancement_report.md | Line 113: `=> 269 passed, 2 warnings in 38.91s` (Line 116: `239 pre-existing + 30 new. Zero failures.`) |
| 4 | Stage 3 Enhancement 2 test count | 291 passed | evaluation/step3_kev_enhancement_report.md | Line 95: `=> 291 passed, 2 warnings in 36.98s` (Line 98: `269 pre-existing + **22 new** in desktop/tests/test_threat_enrichment.py.`) |
| 5 | Stage 3 Enhancement 3 test count | 332 passed | evaluation/step3_citation_verifier_report.md | Line 76: `=> 332 passed, 2 warnings in 45.09s` (Line 79: `291 pre-existing + **41 new** in desktop/tests/test_citation_verifier.py.`) |
| 6 | Stage 3 Enhancements 4 & 5 test count | 373 passed | evaluation/step3_benchmark_harness_report.md | Line 80: `=> 373 passed, 2 warnings in 79.36s` (Line 83: `332 pre-existing + **41 new** in desktop/tests/test_benchmark_harness.py.`) |
| 7 | Total test delta across Stage 3 | 134 new unit tests | docs/ai_evidence/README.md | Line 36: `core/citation_verifier.py, and 134 new unit tests.` |
| 8 | Total test delta (+134) breakdown verification | 30 + 22 + 41 + 41 = 134 | evaluation/step3_benchmark_harness_report.md | Lines 80-83 (sum of 30 HK + 22 KEV + 41 verifier + 41 harness tests) |
| 9 | BUG-01 one-line summary | Python Version Inconsistency & Lack of Prebuilt Wheels (setup.ps1) | docs/troubleshooting_log.md | Line 6: `## BUG-01: Python Version Inconsistency & Lack of Prebuilt Wheels (setup.ps1)` |
| 10 | BUG-02 one-line summary | `py -3.13 -m venv .venv` fails with "Unable to copy ... venvlauncher.exe" — WinError 2 | docs/troubleshooting_log.md | Line 26: `## BUG-02: py -3.13 -m venv .venv fails with "Unable to copy ... venvlauncher.exe" — WinError 2` |
| 11 | BUG-03 one-line summary | `setup.ps1` aborts at the Python check — "無法辨識 'py -3.13' 詞彙" | docs/troubleshooting_log.md | Line 56: `## BUG-03: setup.ps1 aborts at the Python check — "無法辨識 'py -3.13' 詞彙"` |
| 12 | BUG-04 one-line summary | `setup.ps1` dies at the llama.cpp step — `NativeCommandError` from a pip `WARNING` | docs/troubleshooting_log.md | Line 95: `## BUG-04: setup.ps1 dies at the llama.cpp step — NativeCommandError from a pip WARNING` |
| 13 | BUG-05 one-line summary | self-test fails on the report tests — the stub-data gate, not a missing model | docs/troubleshooting_log.md | Line 134: `## BUG-05: self-test fails on the report tests — the stub-data gate, not a missing model` |
| 14 | R1 one-line summary | BUG-01 — Python version window vs. wheels (audit BUG-04) | docs/troubleshooting_log.md | Line 191: `| R1 | BUG-04 | BUG-01 — Python version window vs. wheels | Already fixed in 876a6c9; residual defects found and fixed |` |
| 15 | R2 one-line summary | BUG-02 — marker written unconditionally on second run (audit BUG-05) | docs/troubleshooting_log.md | Line 192: `| R2 | BUG-05 | BUG-02 — marker written unconditionally on second run | **Reproduced on this machine**; fixed in both scripts |` |
| 16 | R3 one-line summary | BUG-03 — pip calls abort the script (audit BUG-06) | docs/troubleshooting_log.md | Line 193: `| R3 | BUG-06 | BUG-03 — pip calls abort the script | Abort not reproducible; different real defect found and fixed |` |
| 17 | R4 one-line summary | BUG-04 — `matplotlib>=3.11.2` breaks resolution (audit BUG-07) | docs/troubleshooting_log.md | Line 194: `| R4 | BUG-07 | BUG-04 — matplotlib>=3.11.2 breaks resolution | Not reproducible; the real constraint is the Python floor |` |
| 18 | Target verified Python interpreter version | 3.13.17 | docs/troubleshooting_log.md | Line 53: `Python 3.13.17 and 3.12.10 reinstalled from the official installers.` |
| 19 | requirements-lock.txt pinned package count | 135 | docs/troubleshooting_log.md | Line 349: `requirements-lock.txt freezes the 135-package set from the verified venv` |
| 20 | Number of baseline evaluation probe rows | 19 | evaluation/baseline_results.csv | Lines 2-20 (19 data rows: B01, F01, T01, T02, B02, F02, P01, T03, T04, B03, F03, T05, T06, T07, P02, B04, F04, T08, T09) |
| 21 | Defective chat tests proportion in Step 2.1 | 7/8 (87.5%) | evaluation/step2_3_weakness_inventory.md | Line 205: `**7 / 8 = 87.5%** carry at least one defect. Only T01 clean.` |
| 22 | Total defective chat tests across Stage 2 (from report) | 8/10 | evaluation/step3_citation_verifier_report.md | Line 5: `8/10 total chat tests carrying citation defects, plus NO_CITATION_VERIFIER` |
| 23 | Total defective chat tests across Stage 2 (from AI evidence) | 8/10 | docs/ai_evidence/README.md | Line 35: `(8/10 total Stage 2 chat tests defective; 7/8 in Step 2.1)` |
| 24 | DISCREPANCY: Total defective chat tests across Stage 2 (from inventory) | 9/10 (9 of 10) | evaluation/step2_3_weakness_inventory.md | Line 21: `9 of 10 chat-style tests carry at least one citation or grounding defect` (Line 250: `9 / 10 chat-style tests across all three steps`) |
| 25 | RAG_LEVEL basic ground-truth coverage | 64% (18.5/29) | evaluation/step2_2_rag_comparison.md | Line 12: `\| ground-truth coverage \| 18.5/29 (64%) \| 21.5/29 (74%) \| 18.5/29 (64%) \|` |
| 26 | RAG_LEVEL standard ground-truth coverage | 74% (21.5/29) | evaluation/step2_2_rag_comparison.md | Line 12: `\| ground-truth coverage \| 18.5/29 (64%) \| 21.5/29 (74%) \| 18.5/29 (64%) \|` |
| 27 | RAG_LEVEL full ground-truth coverage | 64% (18.5/29) | evaluation/step2_2_rag_comparison.md | Line 12: `\| ground-truth coverage \| 18.5/29 (64%) \| 21.5/29 (74%) \| 18.5/29 (64%) \|` |
| 28 | Byte-identical standard vs full single-turn finding | byte-identical | evaluation/step2_2_rag_comparison.md | Line 98: `\| Lab1-Firewall (2 chunks, top_k=6) \| differ (3856 vs 3864 chars) \| **byte-identical** \|` |
| 29 | Weakness 1 (W1) Hong Kong framework coverage | 0 / 12 framework files (0%) | evaluation/step2_3_weakness_inventory.md | Line 17: `0 / 12 framework files (0%)` |
| 30 | Weakness 2 (W2) ungrounded KEV claims count | 4 | evaluation/step2_3_weakness_inventory.md | Line 127: `Ungrounded KEV assertions: 4.` |
| 31 | Weakness 2 (W2) invented ATT&CK sub-technique | T1190.001 | evaluation/step2_3_weakness_inventory.md | Line 128: `T1190.001 does not exist (T1190 "Exploit Public-Facing Application" has no sub-techniques).` |
| 32 | Weakness 3 (W3) citation verification and accuracy tests | 0 | evaluation/step2_3_weakness_inventory.md | Line 19: `239 passed, 0 accuracy tests` (Lines 185-187: `Tests that verify a cited control id exists or carries the right label: 0.`) |
| 33 | Shipped Hong Kong S17 v8.2 controls count | 47 | evaluation/step3_hk_enhancement_report.md | Line 15: `\| core/frameworks/hk_dpo_s17.json \| **47** \| Baseline IT Security Policy (S17) \| v8.2, April 2025 \|` |
| 34 | Shipped Hong Kong G3 v10.2 controls count | 58 | evaluation/step3_hk_enhancement_report.md | Line 16: `\| core/frameworks/hk_dpo_g3.json \| **58** \| IT Security Guidelines (G3) \| v10.2, April 2025 \|` |
| 35 | Total Hong Kong controls in corpus (47 + 58) | 105 | evaluation/results/before_vs_after_summary.csv | Line 3: `hk_compliance,HK controls in corpus,0,105,controls` |
| 36 | Total framework corpora registered after HK addition | 14 | evaluation/step3_hk_enhancement_report.md | Line 49: `HK_DPO_S17 and HK_DPO_G3 registered in _FILES; FRAMEWORK_NAMES now reports 14.` |
| 37 | HK Recall@4 routing OFF | 0.6111 | evaluation/results/offline_benchmark.json | Line 9: `"OFF@4": 0.6111` |
| 38 | HK Recall@4 routing ON | 0.6389 | evaluation/results/offline_benchmark.json | Line 11: `"ON@4": 0.6389` |
| 39 | HK Recall@8 routing OFF | 0.6852 | evaluation/results/offline_benchmark.json | Line 10: `"OFF@8": 0.6852` |
| 40 | HK Recall@8 routing ON | 0.6944 | evaluation/results/offline_benchmark.json | Line 12: `"ON@8": 0.6944` |
| 41 | P01 Stage 3 valid S17/G3 clauses cited | 2 | evaluation/step3_hk_enhancement_report.md | Line 142: `S17 8.1.1, G3 7.1(a)` |
| 42 | P01 Stage 3 invented clauses cited | 0 | evaluation/step3_hk_enhancement_report.md | Line 143: `Invented clauses \| 0 \| **0** \|` |
| 43 | Offline CISA KEV catalog count | 1808 | evaluation/step3_kev_enhancement_report.md | Line 17: `real CISA KEV catalog, **1808** vulnerabilities` |
| 44 | CISA KEV catalogVersion | 2026.11.27 | evaluation/step3_kev_enhancement_report.md | Line 20: `catalogVersion: 2026.11.27` |
| 45 | IOC macro F1 | 1.000 (1.0) | evaluation/results/offline_benchmark.json | Line 181: `"macro_f1": 1.0` (evaluation/step3_kev_enhancement_report.md Line 101: `1.000 across the board`) |
| 46 | KEV classification accuracy (P02 Stage 2 vs Stage 3) | 0/4 -> 4/4 (0.0 -> 1.0) | evaluation/step3_kev_enhancement_report.md | Line 141: `KEV classification \| **0/4** (4 fabricated "Active in KEV") \| **4/4 correct** \|` |
| 47 | Verified negative control CVE-2023-38408 | NOT_IN_KEV_SNAPSHOT | evaluation/results/offline_benchmark.json | Line 198: `"CVE-2023-38408": "NOT_IN_KEV_SNAPSHOT"` |
| 48 | Verified negative control CVE-2024-3094 | NOT_IN_KEV_SNAPSHOT | evaluation/results/offline_benchmark.json | Line 199: `"CVE-2024-3094": "NOT_IN_KEV_SNAPSHOT"` |
| 49 | Exact number of citation verifier defect classes | 5 | evaluation/step3_citation_verifier_report.md | Line 26: `audit_text() detects **five** defect classes, matching the brief.` |
| 50 | Citation verifier defect class names | withdrawn_id, invented_id, mislabelled_title, wrong_edition, ungrounded_kev | evaluation/step3_citation_verifier_report.md | Lines 30-36: table listing `withdrawn_id`, `invented_id`, `mislabelled_title`, `wrong_edition`, `ungrounded_kev` |
| 51 | Citation verifier detector defect-class recall | 1.000 (1.0) | evaluation/results/offline_benchmark.json | Line 208: `"defect_class_recall": 1.0` (evaluation/step3_benchmark_harness_report.md Line 96: `1.000`) |
| 52 | Citation verifier clean false-positive rate | 0.000 (0.0) | evaluation/results/offline_benchmark.json | Line 212: `"clean_false_positive_rate": 0.0` (evaluation/step3_benchmark_harness_report.md Line 97: `0.000`) |
| 53 | Paired ablation groundedness macro (verifier=off) | 0.3714 | evaluation/results/before_vs_after_summary.csv | Line 15: `citation_groundedness,"Groundedness (verifier=off, macro)",,0.3714,ratio` |
| 54 | Paired ablation groundedness macro (verifier=annotate) | 0.3714 | evaluation/results/before_vs_after_summary.csv | Line 18: `citation_groundedness,"Groundedness (verifier=annotate, macro)",,0.3714,ratio` |
| 55 | Paired ablation groundedness macro (verifier=repair) | 0.7083 | evaluation/results/before_vs_after_summary.csv | Line 21: `citation_groundedness,"Groundedness (verifier=repair, macro)",,0.7083,ratio` |
| 56 | Paired ablation total defects (verifier=off) | 20 | evaluation/results/before_vs_after_summary.csv | Line 17: `citation_groundedness,Total defects (verifier=off),,20,count` |
| 57 | Paired ablation total defects (verifier=annotate) | 20 | evaluation/results/before_vs_after_summary.csv | Line 20: `citation_groundedness,Total defects (verifier=annotate),,20,count` |
| 58 | Paired ablation total defects (verifier=repair) | 7 | evaluation/results/before_vs_after_summary.csv | Line 23: `citation_groundedness,Total defects (verifier=repair),,7,count` |
| 59 | Verifier added latency p50 (verifier=off) | 0.0 s (0.0) | evaluation/results/before_vs_after_summary.csv | Line 26: `latency,Verifier added latency p50 (off),0.0,0.0,seconds` |
| 60 | Verifier added latency p50 (verifier=annotate) | 0.02 s (0.02) | evaluation/results/before_vs_after_summary.csv | Line 28: `latency,Verifier added latency p50 (annotate),0.0,0.02,seconds` |
| 61 | Verifier added latency p50 (verifier=repair) in summary CSV | 63.0732 s (63.0732) | evaluation/results/before_vs_after_summary.csv | Line 30: `latency,Verifier added latency p50 (repair),0.0,63.0732,seconds` |
| 62 | DISCREPANCY: Verifier added latency p50 (verifier=repair) in harness report | 63.07 s | evaluation/step3_benchmark_harness_report.md | Line 124: `\| repair \| **0.7083** \| **7** \| **63.07 s** \|` |
| 63 | GPU string (Benchmark & Deployment laptop) | NVIDIA GeForce GTX 1660 Ti with Max-Q Design | docs/troubleshooting_log.md | Line 472: `NVIDIA GeForce GTX 1660 Ti with Max-Q Design, 6.0 GB VRAM, driver 621.14` |
| 64 | GPU string (AI Evidence Portfolio) | NVIDIA GeForce GTX 1660 Ti with Max-Q Design | docs/ai_evidence/README.md | Line 34: `NVIDIA GeForce GTX 1660 Ti with Max-Q Design, 6 GB VRAM` |
| 65 | DISCREPANCY: GPU string recorded during earlier 2026-11-22 audit | NVIDIA GeForce RTX 4080 | docs/troubleshooting_log.md | Line 460: `NVIDIA GeForce RTX 4080, 16.0 GB VRAM (nvidia-smi -L exit 0)` (noted on Line 480 as not matching the laptop's physical GPU) |
| 66 | VRAM (Benchmark & Deployment laptop) | 6.0 GB VRAM (6 GB VRAM) | docs/troubleshooting_log.md | Line 472: `6.0 GB VRAM` (Line 480: `GTX 1660 Ti Max-Q, 6 GB`) |
| 67 | llama-cpp-python wheel version (Stage 2/3 GPU) | 0.4.8+cu124 | docs/ai_evidence/README.md | Line 17: `llama-cpp-python 0.4.8+cu124 (in-process local inference; upgraded from Stage 1 CPU wheel 0.3.36)` |
| 68 | DISCREPANCY: llama-cpp-python wheel version during Stage 1 CPU verification | 0.3.36 | docs/troubleshooting_log.md | Line 154: `llama_cpp 0.3.36 was installed at 14:18:57` (also Line 454) |
| 69 | DISCREPANCY: llama-cpp-python wheel version during Stage 1 initial CUDA test | 0.3.37 | docs/troubleshooting_log.md | Line 476: `llama_cpp_python 0.3.37 from the cu124 index` |
| 70 | GGUF model filename | Qwen3.5-4B-Q4_K_M.gguf | docs/ai_evidence/README.md | Line 17: `Qwen3.5-4B-Q4_K_M.gguf (2.74 GB on disk)` |
| 71 | GGUF model on-disk size | 2.74 GB | docs/ai_evidence/README.md | Line 17: `(2.74 GB on disk)` |
| 72 | Runtime embedding model ID | BAAI/bge-small-en-v1.5 | docs/ai_evidence/README.md | Line 18: `BAAI/bge-small-en-v1.5` |
| 73 | Evidence screenshot 1 | 01_fortis_local_model_preflight.png | docs/ai_evidence/README.md | Line 46: `01_fortis_local_model_preflight.png - Fortis **Model** picker showing local Qwen3.5-4B-Q4_K_M.gguf (2.74 GB) and /health returning status: ok.` |
| 74 | Evidence screenshot 2 | 02_fortis_rag_config_and_offline_bench.png | docs/ai_evidence/README.md | Line 47: `02_fortis_rag_config_and_offline_bench.png - Terminal output of python evaluation/run_benchmark.py --mode offline (BAAI/bge-small-en-v1.5) and pytest passing **373 passed**.` |
| 75 | Evidence screenshot 3 | 03_hermes_api_config_redacted.png | docs/ai_evidence/README.md | Line 48: `03_hermes_api_config_redacted.png - Redacted screenshot of Hermes Agent showing the **DeepSeek 4.1 Flash** provider API configuration *(API key masked)*.` |
| 76 | Evidence screenshot 4 | 04_hermes_dev_session.png | docs/ai_evidence/README.md | Line 49: `04_hermes_dev_session.png - Representative Hermes + DeepSeek 4.1 Flash development & debugging session screenshot.` |
| 77 | Evidence screenshot 5 | 05_artefact_generation_evidence.png | docs/ai_evidence/README.md | Line 50: `05_artefact_generation_evidence.png - Evidence of deterministic chart generation and documentation verification workflow.` |
| 78 | Evidence screenshot 6 | 06_github_actions_ci_green.png | docs/ai_evidence/README.md | Line 51: `06_github_actions_ci_green.png - Screenshot of the green **GitHub Actions CI** run on Vitas-Lau/Fortis: run #4, commit c956c63, success in 2m 45s (https://github.com/Vitas-Lau/Fortis/actions/runs/46823245544).` |
