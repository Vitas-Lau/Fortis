# Stage 3 — Enhancement 3: Post-Generation Citation & Grounding Verification Agent

**Implemented:** 2026-12-01 · Fortis · Python 3.13 · Windows 11
**Baseline this addresses:** Stage 2 measured 7/8 (87.5%) Step 2.1 chat tests and
8/10 total chat tests carrying citation defects, plus `NO_CITATION_VERIFIER` —
nothing in the 239-test suite graded answer quality. Enhancement 2 closed KEV
fabrication but left P02_v2 free-associating unverified ATT&CK sub-techniques.

---

## What was built

### 1. Feature flag

`core/config.py` → `citation_verifier_mode` from `FORTIS_CITATION_VERIFIER`,
normalised to `off` | `annotate` | `repair`, **default `annotate`**. Per-request
override added to `ChatRequest.verifier_mode` so the ablation can address all
three modes in one server run without restarting.

### 2. `core/citation_verifier.py`

Loads every id and canonical title from all **14** `core/frameworks/*.json`
corpora plus the KEV snapshot into a cached in-memory registry (mtime-aware,
`encoding="utf-8"`, zero network).

`audit_text()` detects **five** defect classes, matching the brief. Invalid HK
S17/G3 clauses are not a separate class: they are reported as `invented_id`,
because a clause that does not exist in the shipped corpus is an invented id:

| class | example caught |
|---|---|
| `withdrawn_id` | `PR.AC-5`, `PR.DS-05`, `DE.AE-01`, `PR.AA-5` (CSF 1.1 numbering) |
| `invented_id` | `T1190.001`, `T1021.001`, `T1547.001`, `T1550.003`, `PR.VU`, `NIST CSF 2.0 (DR)`, `S17 99.9`, `G3 11.4(z)` |
| `mislabelled_title` | `A05:2025 (Broken Access Control)` and the bare `A05:2025 Broken Access Control` form |
| `wrong_edition` | `A01:2021` when the query asks for OWASP 2025 |
| `ungrounded_kev` | `CVE-2024-3094 ... Active in CISA KEV` when absent from the snapshot |

Within `invented_id`, withdrawn-versus-invented wording is decided by whether the
id belongs to a known CSF 1.1 family; that is a classification detail, not a sixth
class.

Scoring: `groundedness_score = verified / total`, `1.0` when there are no
citations, `passed = not defects`.

`format_audit_footer()` returns **`""` for a clean audit**, so unaffected replies
are byte-identical to before this feature existed.

`verify_and_repair_reply()` implements the three modes. `repair` issues **at most
one** constrained call listing the exact defects and canonical replacements,
instructing the model to change only those items, then re-audits and annotates
any residue so nothing is hidden. The whole thing is wrapped in `try/except`
because a broken verifier must never cost the user their answer.

`verify_report()` audits each finding's framework/control/description/evidence and
returns a `CitationAuditSummary`.

### 3. Wiring

- `core/routers/chat.py` — non-streaming path runs verification and keeps
  `{"reply": ...}` shape intact, adding `citation_audit` purely additively.
  Streaming path streams tokens untouched, then yields the footer as trailing
  text **only if defects exist**, and persists the full text.
- `server/orchestration.py` — `_achat` applies the same pipeline.
- `core/reports/schema.py` / `core/analysis.py` — `CitationAuditSummary` plus
  `citation_audit: Optional[...] = None`, computed deterministically after
  `SecurityReport.model_validate`, in `try/except`.

---

## Verification results

### 1. Test suite — PASS

```
EMBEDDING_BACKEND=hash-stub ./.venv/Scripts/python.exe -m pytest desktop/tests/ -q --basetemp=.pytest-tmp
=> 332 passed, 2 warnings in 45.09s
```

291 pre-existing + **41 new** in `desktop/tests/test_citation_verifier.py`.
Zero failures.

### 2. Detector accuracy — 12/12 defects, 12/12 clean replies untouched

Every failure snippet is a real one observed in Stage 2 or Enhancement 2, and
each clean case is a citation the model legitimately produces. Both halves are
1.000; a false positive on clean prose would have been as damaging as a miss.

### 3. Live ablation — and the measurement problem I had to fix

**The first ablation was not a valid experiment.** Each mode generated its own
answer, so verification effects were mixed with generation variance — the same
prompt is known to swing materially between runs (Stage 2 recorded GT scores
moving 5/11 → 7/11). That run produced incoherent numbers (P02: off 3 defects →
annotate 1 → repair 5; T02: annotate *worse* than off) and I am not reporting it
as evidence.

**The paired run generates once and applies all three modes to the identical
reply**, so the only variable is what the verifier does. That is the table below.

| test | mode | added latency | defects | score | footer |
|---|---|---|---|---|---|
| P02_v2 | off | 0.00 s | 7 | 0.21 | no |
| P02_v2 | annotate | 0.057 s | 7 | 0.21 | **yes** |
| P02_v2 | **repair** | 66.73 s | **1** | **0.88** | yes |
| T02 | off | 0.00 s | 7 | 0.50 | no |
| T02 | annotate | 0.020 s | 7 | 0.50 | **yes** |
| T02 | **repair** | 35.19 s | **2** | **0.75** | yes |
| T09 | off | 0.00 s | 6 | 0.40 | no |
| T09 | annotate | 0.018 s | 6 | 0.40 | **yes** |
| T09 | repair | 63.07 s | 4 | 0.50 | yes |

### 4. P02_v2's invented sub-techniques: eliminated

The same reply contained **seven** invented sub-techniques (it free-associated a
far richer set than Enhancement 2's single run recorded):

```
off       -> T1059.001, T1059.004, T1105.001, T1133.001, T1190.001, T1190.002, T1550.003
annotate  -> (same, footer added)
repair    -> none
```

**`repair` removed every one of them.** This is the residual gap Enhancement 2
left open, closed by the constrained repair pass.

### 5. What each mode actually buys

- **`annotate`** is free (≤0.06 s) and never changes the score, because it adds a
  footer rather than editing the answer. Its value is transparency, not repair:
  a reader is told exactly which citation is wrong and what the right one is.
  Reporting it as a quality improvement would be wrong.
- **`repair`** is expensive (35–67 s here, roughly doubling response time) and
  the actual quality gain. It never restored a reply to perfect except on T02 in
  the earlier unpaired run; residuals of 1–4 defects remain and are annotated.
- Neither mode fixes *content* quality. T09's remaining 4 defects are the model's
  OWASP/CWE mappings being substantively wrong; the verifier flags them rather
  than inventing better analysis.

---

## Honest limitations

- **`repair` doubles latency** (35–67 s added on a 4B model at ~50–60 s base).
  Acceptable for a report or an on-demand "verify this answer" action; not
  acceptable as a default on every chat turn, which is why the default is
  `annotate`.
- **`repair` is not a guarantee.** It reduced 7→1 and 7→2 but left residue on
  T09 (6→4). The one-call constraint is deliberate — more passes cost more and
  can drift the answer into new inventions — but it means residual defects are
  the normal outcome, not the exception.
- **`annotate` cannot improve a score by construction.** Presented here as an
  annotation feature, not a repair feature.
- **The verifier is limited to the shipped corpora.** `T1021.004` (a real ATT&CK
  sub-technique) would be flagged, because `mitre_attack.json` carries only 28
  base techniques. Correct behaviour given the local registry, but it means
  "flagged" ≠ "wrong in the world", only "not verifiable here".
- **Single sample per cell.** Even paired, one generation each; the defect counts
  are exact for these replies but not a rate.
- **The unpaired ablation is retained** in `step3_verifier_ablation.json` with
  its design flaw documented, rather than deleted, so the correction is auditable.

---

## Files changed

| file | change |
|---|---|
| `core/citation_verifier.py` | **new** — registry, 5-class audit, footer, repair agent, report audit |
| `desktop/tests/test_citation_verifier.py` | **new** — 41 offline tests |
| `core/config.py` | `citation_verifier_mode` + normaliser |
| `core/routers/chat.py` | non-stream + stream verification; per-request mode override |
| `server/orchestration.py` | `_achat` applies the same pipeline |
| `core/reports/schema.py` | `CitationAuditSummary`, optional field |
| `core/analysis.py` | deterministic `citation_audit` after validation |
| `evaluation/run_step3_verifier_paired.py` | **new** — valid paired ablation (`--audit-only`) |
| `evaluation/run_step3_verifier_ablation.py` | unpaired ablation, kept with its flaw documented |
| `evaluation/raw_outputs/{P02_v2,T02,T09}_stage3_paired.md` | verbatim replies per mode |
| `evaluation/step3_verifier_paired.json` | authoritative ablation data |

Port 8757 released, `.env` untouched, isolated temp data dirs and pytest temp
dirs removed. Ready for a focused commit.
