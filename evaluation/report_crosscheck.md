# Cross-check: report.pdf vs evaluation/report_facts.md

Independent adversarial audit for kanban task `t_a6983d1c` (T5). The report was read from the rendered PDF, not from `docs/report_content.py`.

| Item | Value |
|---|---|
| Artifact audited | `report.pdf` |
| PDF SHA-256 | `d6d50af4d0695f01158054c13027f0293290e0e49eaea9781b041b27e8ff7838` |
| Facts sheet SHA-256 | `b15f48df0817f8e1d3f2ace70d6b8c0aada398640e546b03d74d4ff9e68739c9` |
| Content module SHA-256 | `d3520d1675fdfa45024644dd358386d95b8c07493d4a13e2686d3860c9de977c` |
| Extractor | PyMuPDF 2.1 / MuPDF 1.28.6 (Python 3.13) |
| Audit timestamp | 2026-12-14 16:44 (UTC+08:00) - independent X4 re-audit of the rebuilt PDF; see Post-fix addendum and X4 re-verification |

**Method.** Full text and block bounding boxes were extracted with PyMuPDF. Every numeric token, version string, framework/corpus count, clause/CVE/ATT&CK ID, test count, percentage and latency value in the PDF was mapped to a row in `evaluation/report_facts.md`. Repeated occurrences of the same value are counted once and listed with all locations. Rhetorical enumerations (e.g. 'four decisions', 'three weaknesses'), headings, page furniture, reference bibliographic details and legal/standard identifiers used as citations were treated as STRUCTURAL and are not counted. The report was independently rebuilt to a scratch path with `docs/build_report.py --out <scratch>/rebuild.pdf`; its extracted text is byte-identical to `report.pdf` (28,310 characters), so the builder's word counts apply to the shipped PDF.

## Summary

**OK=58 MISMATCH=0 UNSUPPORTED=29**

STRUCTURAL items (headings, references, page furniture, rhetorical enumerations) were reviewed separately and are excluded from the three counts above.

## MISMATCH and UNSUPPORTED items

**MISMATCH: none.** No value in the PDF differs from its supporting fact-sheet row.

### UNSUPPORTED (no supporting row in `evaluation/report_facts.md`)

| # | Location | Claim as rendered in the PDF | PDF value | facts.md support | Corroboration (outside the fact sheet) |
|---|---|---|---|---|---|
| U01 | §1 p2; §2 p2 | Platform is Windows 11 | Windows 11 | none | No facts.md row names the OS. Corroborated by docs/ai_evidence/README.md:34 ('Empirically verified every hypothesis on Windows 11') and docs/troubleshooting_log.md:3 ('Platform: Windows 11 (10.0.26300)'). |
| U02 | §1 p2 | Zero external API calls at inference time | zero external API calls | none | No facts.md row. Corroborated by README.md:17 ('All runtime data and inference stay strictly on the local machine') and docs/ai_evidence/README.md:17 (in-process local inference). |
| U03 | §2 p2 | BUG-01: setup.ps1 accepted Python 3.14 | Python 3.14 | F9 is a title-only row | F9 gives only the BUG-01 heading. Detail corroborated by docs/troubleshooting_log.md:9-11 and :21. |
| U04 | §2 p2 | BUG-03: py -3.13 passed as one string PowerShell could not resolve | py -3.13 | F11 is a title-only row | F11 gives only the BUG-03 heading/error text. Detail corroborated by docs/troubleshooting_log.md:56 and the setup.ps1 change notes. |
| U05 | §2 p2; App A p10 | Wheel window 3.11-3.14 (3.13 preferred), 3.10 lacks matplotlib/torch; 3.14 had no usable wheels | 3.11-3.14, 3.13, 3.10, 3.14 | F14 is a title-only row | F14 ('Python version window vs. wheels') carries no values. Corroborated by docs/troubleshooting_log.md:24, :232-234, :347, :407. |
| U06 | §3 p3 | The module has four official lab documents | four | F20 supports the 19 rows only | No facts.md row for the document count (the 19 probe rows are OK via F20). Corroborated by evaluation/step2_3_weakness_inventory.md:203 ('4 lab documents') and by the four module lab files in evaluation/baseline_results.csv: firewall-config.txt, iam-policy.json, large-policy-document.txt, vulnerable-app.py (the fifth sample_file, simulated_soc_alert.log, is the KEV probe fixture). |
| U07 | §3 p3 | Hong Kong benchmark poses 20 questions (HK01-HK20) | 20 | none | No facts.md row. Corroborated by evaluation/datasets/hk_soc_benchmark.json (20 objects) and evaluation/step3_hk_enhancement_report.md:78. |
| U08 | §3 p3 | All 38 expected control references resolve to real corpus entries | 38 | none | No facts.md row. Benchmark file carries 38 expected_control_ids; independently re-resolved 38/38 against core/frameworks/hk_dpo_s17.json (47 ids) and hk_dpo_g3.json (58 ids). Also evaluation/step3_hk_enhancement_report.md:83. |
| U09 | §3 p3 | Two negative/edge questions excluded from scoring | two | none | No facts.md row. HK19/HK20 have empty expected_control_ids; evaluation/step3_hk_enhancement_report.md:120. |
| U10 | §3 p3; §7 p6 | 18 scored questions | 18 | none | No facts.md row. evaluation/results/offline_benchmark.json hk_retrieval.scored_questions=18; hk_retrieval_ablation.json lists 18 scored per-question entries (HK19/HK20 null). |
| U11 | §3 p3; §8 p7; App A p10 | The same prompt's ground-truth score swung between runs (5/11 to 7/11) | 5/11 to 7/11 | none | No facts.md row. Corroborated by evaluation/step2_3_weakness_inventory.md:279 ('Step 2.1 repeats showed GT scores moving 5/11 -> 7/11 across identical prompts') and evaluation/step3_citation_verifier_report.md:93. |
| U12 | §4 p4 | P01 refused the S17/G3 question and fell back to PCI DSS, ISO and HIPAA | P01 refusal; PCI DSS / ISO / HIPAA | F29 covers 0/12 only | No facts.md row for the refusal/fallback. Corroborated by evaluation/baseline_results.csv P01 row: actual citations include ISO_27001, PCI_DSS, HIPAA; 'declined/flagged the gap: True'; 'fell back to generic frameworks: True'. |
| U13 | §5 p4 | Two extraction bugs: RFC 5737 documentation ranges; .example reserved TLD | RFC 5737; .example | none | No facts.md row. Corroborated by evaluation/step3_kev_enhancement_report.md:59-65, core/threat_enrichment.py:61/:124-141, and desktop/tests/test_threat_enrichment.py:114-120. |
| U14 | §5 p4; App A p10 | Repair eliminated all seven invented ATT&CK sub-techniques in P02_v2 | seven | none | No facts.md row. evaluation/step3_citation_verifier_report.md:114-121 lists exactly 7 IDs in the P02_v2 base reply: T1059.001, T1059.004, T1105.001, T1133.001, T1190.001, T1190.002, T1550.003 (repair -> none). |
| U15 | §5 p4 | Charts generated at 300 DPI | 300-DPI | none | No facts.md row. Corroborated by evaluation/run_benchmark.py:599/:647/:678 (`fig.savefig(path, dpi=300)`). |
| U16 | §5 p4 | CI runs on ubuntu-latest with Python 3.13 | ubuntu-latest; Python 3.13 | none | No facts.md row. Corroborated by .github/workflows/ci.yml (`runs-on: ubuntu-latest`; `python-version: "3.13"`). |
| U17 | §6 p5 | Fortis ships four analytical personas | four | none | No facts.md row. core/rag.py:44-50 ROLE_PRESETS actually defines five role strings: general, grc, code, osint, cti; the server's valid role set is chat/grc/code/osint/cti and the HK benchmark's soc_role set is grc/cti/general/code. The PDF merges osint+cti into one 'OSINT/CTI persona', so 'four' is a presentational grouping, not the literal preset count. |
| U18 | §7 p6 | cp950 encoding concern in verbatim PDF chunking | cp950 | none | No facts.md row. Corroborated by evaluation/step3_hk_enhancement_report.md:45/:52 (zh-HK Windows default codec) and core/frameworks/__init__.py:30. |
| U19 | §7 p6 | The eight-character minimum | eight | none | No facts.md row. Corroborated by core/frameworks/hk_dpo_g3.json:175 ('A minimum length of at least eight characters'). |
| U20 | §7 p6 | The two-year assessment cycle | two-year | none | No facts.md row. Corroborated by core/frameworks/hk_dpo_s17.json:455 and :465 ('at least once every two years'). |
| U21 | §7 p6 | HK07 and HK14 fell from 1.0 to 0.5 Recall@8 with routing on | 1.0 -> 0.5 | none | No facts.md row. Corroborated by evaluation/results/offline_benchmark.json: HK07/HK14 OFF@8=1.0, ON@8=0.5. |
| U22 | §8 p7 | Correct specific control example: S17 11.1.1 on least privilege | S17 11.1.1 | none | No facts.md row. Corroborated by evaluation/step3_hk_enhancement_report.md:164 (least privilege -> S17 11.1.1, G3 11.1(a)); the identifier exists in core/frameworks/hk_dpo_s17.json. |
| U23 | §8 p7 | HK01 scores 0.00 recall under every configuration | 0.00 | none | No facts.md row. Corroborated by evaluation/results/offline_benchmark.json: HK01 OFF@4/OFF@8/ON@4/ON@8 all 0.0. |
| U24 | §8 p7 | T09 retained four defects after repair | four | none | No facts.md row. Corroborated by evaluation/step3_citation_verifier_report.md:110 (repair defects=4) and :135; evaluation/step3_paired_run.log:94. |
| U25 | §8 p7 | mitre_attack.json carries only 28 base techniques and no sub-techniques | 28; no sub-techniques | none | No facts.md row. Independently counted core/frameworks/mitre_attack.json: 39 entries = 11 TA#### tactics + 28 T#### techniques + 0 T####.### sub-techniques. |
| U26 | §8 p7 | T1021.004 is a legitimate citation flagged by the verifier | T1021.004 | none | No facts.md row. Corroborated by evaluation/step3_citation_verifier_report.md:153-155 and evaluation/step3_benchmark_harness_report.md:186. |
| U27 | App A p10 | retrieve() fallback bug scored HK13/HK15/HK18 as zero recall | HK13, HK15, HK18 | none | No facts.md row. Corroborated by evaluation/step3_benchmark_harness_report.md:150-152. |
| U28 | App A p10 | Fallback bug depressed routing-ON Recall@4 to 0.5093 against a true 0.6389 | 0.5093; 0.6389 | F38 covers 0.6389 only | 0.5093 has no facts.md row (0.6389 is F38). Corroborated by evaluation/step3_benchmark_harness_report.md:152. |
| U29 | App A p10 | A chart plotted fabricated 0.0 Stage 2 baselines never measured in that form | 0.0 | none | No facts.md row. Corroborated by evaluation/step3_benchmark_harness_report.md:158. |

## Mechanical checklist

| # | Requirement | Result | Evidence |
|---|---|---|---|
| 1 | Exactly 10 numbered body sections | **PASS** | Heading blocks `1. Introduction` through `10. Conclusion` found on pp2-8; no section 11. Running-header repeats of the current section title are page furniture, not extra sections. |
| 2 | References section present with Harvard-style entries | **PASS** | p9 `References`: 12 entries (CIS; CISA; DPO 2025a; DPO 2025b; HKSAR 1996 Cap. 486; HKSAR 2025 Cap. 653; kenobicjj; MITRE; NIST 2024; NIST 2025; OWASP; Vitas-Lau), each author/organisation + (year) + title + publisher or URL, most with an accessed date, and a hanging indent. |
| 3 | Appendix A, B, C all present | **PASS** | p10 `Appendix A - AI Engineering Reflection`; p11 `Appendix B - AI Declaration`; p12 `Appendix C - Reproducibility and Evidence Index`. |
| 4 | AI declaration has exactly one checked row and it is P1 | **PASS** | Page 11 has exactly one `[X]` cell at y=316.0, inside the P1 row band (316.0-337.6); S1 and A1-A11 render `[ ]`. |
| 5 | Every figure in `docs/report_content.py` appears in the PDF | **PASS** | Manifest: 5 figures. PDF: exactly 5 embedded images, on pp3/5/6/7/8, with pixel dimensions matching the 5 source PNGs in order: 2130x2218, 2880x1800, 3600x1500, 2100x1500, 3900x1500. |
| 6 | No text overflow; no orphaned figure caption | **PASS** | PyMuPDF bbox audit of all 12 pages: 0 body-frame violations (20 mm) and 0 safe-margin violations (9 mm), text or image. Figure 1-5 captions sit on the same page as their image, 2.9 pt below it. The `Figure 1:`/`Figure 2:` strings on p12 are Appendix C table cells, not captions. |
| 7 | Body 2100-2500 words; reflection 400-500 words | **PASS** | Scratch rebuild of the current PDF, text-identical to `report.pdf`, printed `body_words=2427 reflection_words=455` with asserts enabled. Independent PDF recount gives 2430 body words (whitespace split, prose only; 2483 including section headings) and 455 reflection words. Both inside the gates. |

## Notes and residual observations

1. **Upstream word count is stale.** An earlier parent handoff recorded `body_words=2438`; the current `report_content.py` reproducibly prints `2427`, and the shipped PDF is text-identical to that rebuild. Both values are inside 2100-2500, so the gate passes either way, but 2438 cannot be reproduced from the current artifacts.
2. **Known fact-sheet discrepancies are resolved consistently, not mismatched.** The facts sheet records conflicting sources and the PDF uses one side of each: 8/10 (F22/F23) vs 9/10 (F24); 63.07 s (F62) vs 63.0732 s (F61); GTX 1660 Ti (F63/F64) vs RTX 4080 (F65); 0.4.8+cu124 (F67) vs 0.3.36/0.3.37 (F68/F69). No PDF value contradicts the row it cites.
3. **The fact sheet is not a complete index.** 29 claims are absent from `report_facts.md` even though each is corroborated by an on-disk artifact (column 6 above). This is an audit-trail gap, not a factual error; adding the missing rows would make the report's evidence claim literal.
4. **Pre-submission manual field (resolved).** The pre-fix cover rendered `Student ID: [Enter Student ID]`. The fix pass replaced it (A6): the current PDF renders `Student ID: 10964897`, and `[Enter Student ID]` occurs 0 times.
5. **Scope note.** 19 probe rows (F20), the 105-control corpus (F35/F36), the 1808-entry KEV snapshot (F43) and all headline test/latency/recall values match exactly. No fabricated or contradicted headline number was found.

**Verdict: SHIP**

## Post-fix addendum (targeted re-audit, 2026-12-14 16:32 UTC+08:00)

The audit above was performed on PDF `7fc593a0...`. A targeted fix pass then changed
four prose strings, two reference entries, the cover identity and the Appendix C
column layout. No benchmark metric, chart, CSV or JSON was touched. The PDF was
rebuilt to `d6d50af4...` and every changed requirement was re-verified against the
rebuilt file:

| # | Fix | Requirement | Evidence in rebuilt PDF |
|---|---|---|---|
| A1 | HK ordinance conflation | `Personal Data (Privacy) Ordinance (Cap. 653)` must not appear | 0 occurrences (was 2). `Personal Data (Privacy) Ordinance (Cap. 486)` appears 2x; the normalised `Protection of Critical Infrastructures (Computer Systems) Ordinance (Cap. 653)` is present once. Regex `Privacy\) Ordinance \(Cap\. 653` returns 0 matches. |
| A2 | Figure 2 caption | must match the shipped screenshot | `main (commit c956c63), completing green in 2m 45s` present exactly once |
| A3 | Section 4 parenthetical | scope `only T01` to the eight Step 2.1 tests | `seven of the eight in Step 2.1, where only T01 was` present exactly once |
| A4 | Section 6 persona count | reconcile with `core/rag.py` | `four analytical persona groups (five presets)` present exactly once |
| A5 | Appendix C column 1 | no mid-extension break, one page, no overflow | 16 rows; programmatic check confirms every break ends with `/` or `_`, widest line 44.4 mm against 47.9 mm usable width, 0 violations; table wholly on page 12 |
| A6 | Student identity | name and ID on the cover, placeholder gone | `Lau Yuk Ngok, Vitas` 1x, `Student ID: 10964897` 1x, `[Enter Student ID]` 0x; PDF `/Author` = `Lau Yuk Ngok, Vitas` |

Word-count gates after the rebuild, three independent counters:

| Counter | Body | Appendix A |
|---|---|---|
| Builder (markup stripped, punctuation-only tokens dropped) | 2427 | 455 |
| Whitespace `str.split()` | 2454 | 459 |
| Regex token scan | 2488 | 464 |
| Gate | <= 2500 PASS | <= 500 PASS |

Mechanical re-checks: pages=12, figures 5/5 embedded, `overflow=none` on all pages,
visual inspection of pages 1, 2, 9 and 12 clean.

**Verdict: SHIP**

## X4 independent re-verification (2026-12-14 16:44 UTC+08:00)

Independent re-audit of the shipped `report.pdf` after the fix pass. Extractor: PyMuPDF 2.1 / MuPDF 1.28.6. Artifact: 1,075,979 bytes, mtime 2026-12-14 16:00:42, 12 pages. SHA-256 `d6d50af4d0695f01158054c13027f0293290e0e49eaea9781b041b27e8ff7838`.

| Check | Result | Evidence |
|---|---|---|
| Cap. 653 never labelled PDPO | **PASS** | 0 matches for `Personal Data (Privacy) Ordinance (Cap. 653)`; 0 occurrences of `PDPO`. Cap. 653 appears only as the critical-infrastructure statute (Section 1), the S17/G3 mapping target (Section 9) and the PCICO reference entry. |
| Cap. 486 present | **PASS** | `Personal Data (Privacy) Ordinance (Cap. 486)` appears 2x (Section 1 p2, References p9). |
| Fig 2 caption vs screenshot | **PASS** | `Figure 2: GitHub Actions continuous integration run on main (commit c956c63), completing green in 2m 45s.` exactly 1x. The embedded `docs/ai_evidence/06_github_actions_ci_green.png` was read visually: repository Vitas-Lau/Fortis, CI run #4, branch `main`, commit `c956c63`, status Success, total duration 2m 45s. |
| S4 scoping | **PASS** | `seven of the eight in Step 2.1, where only T01 was clean` exactly 1x, inside the `Eight of the ten chat-style tests` sentence. |
| Persona wording | **PASS** | `four analytical persona groups (five presets)` exactly 1x. |
| Page overflow | **PASS** | Programmatic bbox audit of all 12 pages: 0 body-frame violations (20 mm) and 0 safe-margin violations (9 mm), text or image, 0.75 pt tolerance. Visual QA of pp1, 2, 4, 5, 9 and 12 clean. |
| Figures | **PASS** | 5 embedded images on pp3/5/6/7/8; every Figure 1-5 caption is on the same page as its image (`Figure 1`/`Figure 2` also occur as Appendix C cell labels on p12). |
| Word counts | **PASS** | Builder: body 2427, Appendix A 455 (asserts enabled). Independent PDF recount: body 2430 whitespace (prose only; 2483 including headings), Appendix A 455. Caps: 2500 / 500. |
| Student identity | **PASS** | `Student ID: 10964897` 1x, `[Enter Student ID]` 0x, PDF `/Author` = `Lau Yuk Ngok, Vitas`. |
| Rebuild text identity | **PASS** | Independent rebuild to a scratch path is text-identical to the shipped PDF (28,310 characters, all 12 pages); the two hashes differ only in PDF creation timestamp. |

**Verdict: SHIP**
