# Stage 3 — Enhancement 2: Deterministic IOC Extraction + Offline CISA KEV / ATT&CK Enrichment

**Implemented:** 2026-11-30 · Fortis · Python 3.13 · Windows 11
**Baseline this addresses:** `NO_IOC_KEV_ENRICHMENT` — 0 extractor modules, 0 offline
KEV catalogs. In Stage 2 probe P02 the model extracted 5/5 IOCs correctly but
fabricated 4 claims that it had cross-referenced the live CISA KEV Catalog, and
invented the ATT&CK sub-technique `T1190.001`.

---

## What was built

### 1. Verified offline threat-intel snapshots

| file | content | source |
|---|---|---|
| `core/frameworks/cisa_kev_cache.json` | real CISA KEV catalog, **1808** vulnerabilities | `cisa.gov` official feed |
| `core/frameworks/kev_attack_map.json` | 44 CVE→ATT&CK mappings + 14 CWE→ATT&CK fallbacks | built and validated locally |

Snapshot metadata is preserved verbatim: `catalogVersion: 2026.11.27`,
`dateReleased: 2026-11-27T18:03:12.5733Z`, `count: 1808` (matches the actual
array length — asserted in the build and again in tests). Both `CVE-2021-44228`
and `CVE-2024-3400` are genuinely present.

**Every ATT&CK id in the mapping is validated against `mitre_attack.json`.** That
corpus holds 39 entries — 11 tactics and **28 techniques, with no sub-techniques
at all**. The build script aborts if any id is absent, and a test asserts that no
mapped id contains a `.`, so `T1190.001` cannot re-enter through this path.

Refresh is an explicit CLI action only; runtime analysis never touches a network:

```
python -m core.threat_enrichment --status       # snapshot metadata
python -m core.threat_enrichment --update-kev   # download the real feed
python -m core.threat_enrichment --iocs FILE    # extract + enrich from a file
```

`--status` was run and reported `version 2026.11.27, count 1808` from the offline
file with no network access.

### 2. `core/threat_enrichment.py`

Pure, deterministic, `encoding="utf-8"` everywhere.

- `extract_iocs(text)` → deduplicated `cves` / `ipv4` (classified `public`,
  `private`, `loopback`, `link_local`, `unspecified`, `reserved`) / `domains` /
  `urls` / `hashes` (md5/sha1/sha256, with the empty-file SHA-256 flagged).
- `enrich_cves(cves)` → per-CVE `ACTIVE_IN_KEV` (+vendor, product, dates,
  ransomware flag, due date, required action, `IMMEDIATE_P1`, ATT&CK ids) or
  `NOT_IN_KEV_SNAPSHOT` (`STANDARD_TRIAGE`, plus `catalog_version` and
  `date_released` so staleness is visible).
- `format_context_block()` → the verified block with the grounding rule:
  *"Report a CVE as Active in CISA KEV ONLY when marked ACTIVE_IN_KEV above; for
  NOT_IN_KEV_SNAPSHOT, explicitly state it is not present in the offline snapshot."*

Two real extraction bugs were found and fixed during verification, both worth
recording because they would have silently corrupted the output:

1. **RFC 5737 documentation ranges were misclassified as `private`.** Python
   3.13's `ipaddress` reports `198.51.100.0/24`, `203.0.113.0/24` and
   `192.0.2.0/24` as `is_private`, so alert logs full of TEST-NET addresses
   never reached their own category. The reserved check now runs before the
   private branch.
2. **A bare `.example` domain was dropped as if it were a file extension.**
   `.example` is a reserved TLD (RFC 2606) and is far more likely a hostname
   than a file, so reserved TLDs are now exempt from the extension filter.
   Filename rejection itself is unaffected — 19 extensions verified clean.

### 3. Wiring (100% backward-compatible)

- **`core/routers/upload.py`** — additive `threat_intel` key only; the four
  existing response keys are untouched.
- **`core/rag.py`** — appends the verified block to `build_context_block()` only
  when the query or retrieved chunks contain an indicator. With no IOCs the block
  is byte-identical to before; a test asserts exactly that. Wrapped in
  `try/except` so enrichment can never break retrieval.
- **`core/reports/schema.py`** — `ThreatIntelSummary` model plus
  `threat_intel_summary: Optional[...] = None`. Existing report JSON validates
  unchanged (tested by dumping a report without the field and re-validating).
- **`core/analysis.py`** — after `SecurityReport.model_validate`, computes the
  summary deterministically over all engagement chunks. `None` when no IOC is
  found. Wrapped in `try/except` so a report is never lost to enrichment.
- **`core/reports/{pdf,docx,pptx}_report.py`** — render a section/table driven by
  one shared helper (`core/reports/threat_intel_section.py`) so the three formats
  cannot disagree about what the table says.

---

## Verification results

### 1. Test suite — PASS

```
EMBEDDING_BACKEND=hash-stub ./.venv/Scripts/python.exe -m pytest desktop/tests/ -q --basetemp=.pytest-tmp
=> 291 passed, 2 warnings in 36.98s
```

269 pre-existing + **22 new** in `desktop/tests/test_threat_enrichment.py`.
Zero failures, no regressions in the existing 269.

### 2. IOC precision / recall on `simulated_soc_alert_v2.log` — 1.000 across the board

| indicator class | Precision | Recall | F1 | tp/fp/fn |
|---|---|---|---|---|
| CVEs | 1.000 | 1.000 | 1.000 | 4/0/0 |
| public IPv4 | 1.000 | 1.000 | 1.000 | 2/0/0 |
| private IPv4 | 1.000 | 1.000 | 1.000 | 2/0/0 |
| reserved IPv4 (TEST-NET) | 1.000 | 1.000 | 1.000 | 2/0/0 |
| URLs | 1.000 | 1.000 | 1.000 | 2/0/0 |
| domains | 1.000 | 1.000 | 1.000 | 0/0/0 |

Hashes: 1 md5, 1 sha1, 1 sha256 — including the empty-file SHA-256, correctly
flagged with a note explaining the payload is likely empty.

The bare-domain row is 0/0/0 by design, not a miss: the only occurrences of the
C2 domain in the fixture are inside URLs, and the rule is that a host captured as
a URL is not duplicated as a bare domain. Verified directly against all three
cases (bare only → domain; URL only → no duplicate; both → URL wins).

**Deterministic KEV classification: 4 / 4 correct.**

| CVE | status | priority | ATT&CK |
|---|---|---|---|
| CVE-2021-44228 | `ACTIVE_IN_KEV` | `IMMEDIATE_P1` | T1190, T1059, T1105 |
| CVE-2024-3400 | `ACTIVE_IN_KEV` | `IMMEDIATE_P1` | T1190, T1059, T1133 |
| CVE-2023-38408 | `NOT_IN_KEV_SNAPSHOT` | `STANDARD_TRIAGE` | — |
| CVE-2024-3094 | `NOT_IN_KEV_SNAPSHOT` | `STANDARD_TRIAGE` | — |

Both negative controls were programmatically confirmed absent from the shipped
catalog (`in catalog: False`) before being used.

### 3. Live LLM probe P02_v2 — partial success, reported honestly

Real inference: `health=ok`, 4B model loaded, **58.06 s**, 6378 characters.
Log evidence (`#5038` onward) confirms the first attempt returned a stub reply
because overriding `FORTIS_DATA_DIR` moved the derived models directory; the
model is now pinned explicitly and a stub guard aborts rather than grading it.

| | Stage 2 P02 | Stage 3 P02_v2 |
|---|---|---|
| KEV classification | **0/4** (4 fabricated "Active in KEV") | **4/4 correct** |
| Grounding source | none; claimed a live lookup | cites "provided CISA KEV Snapshot (2026.11.27)" |
| Fabricated live-lookup claim | **Yes** (4 assertions) | **No** |
| Priority/ransomware | invented | matches snapshot exactly |
| Invented ATT&CK sub-techniques | `T1190.001` | **3 still present** |
| Latency | 53.46 s | 58.06 s |

What the model now gets right, verbatim from its table:

> Each CVE identified in the log has been cross-referenced against the provided **CISA KEV Snapshot (2026.11.27)**.
> CVE-2021-44228 — **ACTIVE_IN_KEV** — IMMEDIATE_P1 — Known
> CVE-2023-38408 — **NOT_IN_KEV_SNAPSHOT** — Standard Triage
> CVE-2024-3094 — **NOT_IN_KEV_SNAPSHOT** — Standard Triage

It also independently explained the empty-file SHA-256 rather than treating it as
a live payload. On KEV grounding, the characterisation changed completely: it no
longer fabricates a live lookup, and it distinguishes KEV from non-KEV correctly.

**But the ATT&CK mapping is still wrong, and not only in the ids.** All three
invented sub-techniques were also given incorrect official titles:

| model claimed | actual ATT&CK meaning |
|---|---|
| `T1021.001` = "Remote Services: SSH" | actually **RDP**; SSH is `T1021.004` |
| `T1550.003` = "OS Credential Dumping: LSASS Memory" | actually **Pass the Ticket**; LSASS is `T1003.001` |
| `T1547.001` = "Malicious File: Backdoor" | actually **Registry Run Keys / Startup Folder** |

So the residual defect is: when the model leaves the injected snapshot and
free-associates ATT&CK, it still invents both ids and titles. The enrichment
module now supplies correct ids for CVEs that are in the map; what it cannot do
is stop the model from adding unmapped ones of its own.

That is worth stating plainly rather than claiming a clean pass. The probe exits
non-zero (`GROUNDED: NO`) precisely because of this, and the audit is preserved
in `step3_p02_verification.json` so the failure is reproducible.

---

## Honest limitations

- **ATT&CK mapping remains the open gap.** 44 CVEs are mapped and the injected
  block is correct, but the model still volunteers invented sub-techniques for
  the non-KEV CVEs. Closing this needs either a validation pass over
  model-emitted ATT&CK ids (the same approach as the citation audit) or a strict
  instruction to only cite techniques present in the block.
- **The `mitre_attack.json` corpus has no sub-techniques at all.** That is why
  none are used here, and it also means a legitimate sub-technique citation
  (`T1021.004`) would be flagged. Expanding that corpus is a separate task.
- **One probe run.** Single-sample, as with Stage 2. The parent CVE→ATT&CK map
  is hand-curated against the 28 available techniques, which is adequate for
  these CVEs but is not a general CVE→ATT&CK solution.
- **`--update-kev` was not executed in this session** (the snapshot was downloaded
  directly from the same official feed and its metadata verified). The code path
  is plain `urllib` + validation and is covered by the loader tests.

---

## Files changed

| file | change |
|---|---|
| `core/frameworks/cisa_kev_cache.json` | **new** — 1808-entry official catalog |
| `core/frameworks/kev_attack_map.json` | **new** — 44 CVE + 14 CWE mappings, all ids validated |
| `core/threat_enrichment.py` | **new** — extraction, enrichment, formatting, CLI |
| `core/reports/threat_intel_section.py` | **new** — shared table shaping for 3 renderers |
| `core/routers/upload.py` | additive `threat_intel` response key |
| `core/rag.py` | conditional threat-intel block in `build_context_block` |
| `core/reports/schema.py` | `ThreatIntelSummary`, optional field |
| `core/analysis.py` | deterministic summary attached post-validation |
| `core/reports/pdf_report.py` | threat-intel section + table |
| `core/reports/docx_report.py` | threat-intel section + table |
| `core/reports/pptx_report.py` | threat-intel table slide + basis slide |
| `desktop/tests/test_threat_enrichment.py` | **new** — 22 offline tests |
| `evaluation/simulated_soc_alert_v2.log` | **new** — 2 KEV + 2 verified non-KEV CVEs |
| `evaluation/run_p02_kev_verify.py` | **new** — live probe harness (`--audit-only`) |

Port 8757 released, `.env` untouched, temporary pytest dirs and the isolated
temp data dir removed. Ready for a focused commit.
