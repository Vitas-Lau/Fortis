"""Unified, isolated benchmark harness for Fortis.

One entry point, three modes:

  offline  zero LLM. Retrieval ablation + IOC/KEV + verifier accuracy.
  compile  reads already-verified empirical artifacts and produces the
           before/after summary and the publication charts.
  live     end-to-end GPU run of the four probes on a single headless server.

Persistence is always isolated: FORTIS_DATA_DIR points at a temp directory that
is removed in ``finally``, so a benchmark run can never touch the user's real
engagements. ``live`` additionally pins FORTIS_MODEL_PATH, because overriding the
data dir moves the derived models directory and the server would otherwise fall
back to stub replies and quietly grade nothing.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from evaluation import metrics  # noqa: E402

EVAL = os.path.join(ROOT, "evaluation")
RESULTS = os.path.join(EVAL, "results")
RAW = os.path.join(EVAL, "raw_outputs")
DATASETS = os.path.join(EVAL, "datasets")
PORT = 8757
HOST = f"http://127.0.0.1:{PORT}"

# ---- verifier accuracy fixtures (real Stage 2 / Enhancement 2 failures) ----

DEFECT_FIXTURES = [
    ("withdrawn_id", "This violates PR.AC-5 and PR.DS-05.", ""),
    ("withdrawn_id", "The control DE.AE-01 applies.", ""),
    ("withdrawn_id", "Aligned to PR.AC and PR.DS-06.", ""),
    ("invented_id", "NIST CSF 2.0 (DR) covers recovery.", ""),
    ("invented_id", "The exploit maps to T1190.001.", ""),
    ("invented_id", "SSH abuse maps to T1021.001.", ""),
    ("invented_id", "Persistence via T1547.001.", ""),
    ("invented_id", "Credential access via T1550.003.", ""),
    ("mislabelled_title", "A05:2025 (Broken Access Control) applies.", ""),
    ("mislabelled_title", "The issue is A05:2025 Broken Access Control.", ""),
    ("wrong_edition", "A01:2021 Broken Access Control applies.", "OWASP Top 10:2025"),
    ("ungrounded_kev", "CVE-2024-3094 is Active in CISA KEV Catalog.", ""),
]

CLEAN_FIXTURES = [
    ("This maps to PR.AA and DE.CM under NIST CSF 2.0.", ""),
    ("A01:2025 Broken Access Control is the top risk.", "OWASP Top 10:2025"),
    ("S17 11.1.1 requires least privilege.", ""),
    ("G3 11.4(b) mandates a password policy.", ""),
    ("This is T1190 and T1059.", ""),
    ("Falls under TA0001 initial access.", ""),
    ("CVE-2021-44228 is Active in CISA KEV Catalog.", ""),
    ("CWE-89 is SQL injection.", ""),
    ("ISO 27001 A.8.20 covers network security.", ""),
    ("CIS Control 4 requires secure configuration.", ""),
    ("The policy requires annual reviews and strong authentication.", ""),
    ("Nothing citable in this sentence at all.", ""),
]

# IOC ground truth for simulated_soc_alert_v2.log, hand-labelled.
IOC_GT = {
    "cves": {"CVE-2021-44228", "CVE-2024-3400", "CVE-2023-38408", "CVE-2024-3094"},
    "public_ipv4": {"185.220.101.42", "45.155.205.233"},
    "private_ipv4": {"10.0.31.14", "10.0.31.1"},
    "reserved_ipv4": {"198.51.100.23", "203.0.113.77"},
    "urls": {"https://update-cdn-sync.example/beacon",
             "http://update-cdn-sync.example/a.sh"},
}
KEV_POSITIVE = {"CVE-2021-44228", "CVE-2024-3400"}
KEV_NEGATIVE = {"CVE-2023-38408", "CVE-2024-3094"}


def log(msg: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


# --------------------------------------------------------------------------- #
# offline mode
# --------------------------------------------------------------------------- #

def _hk_retrieval_ablation(embedding_backend: str) -> Dict:
    """Recall@4/@8 for the HK benchmark, routing OFF vs ON.

    Uses the production retrieval path so the numbers describe the shipped
    system, not a reimplementation of it.
    """
    tmp = tempfile.mkdtemp(prefix="fortis-bench-hk-")
    os.environ["FORTIS_DATA_DIR"] = tmp
    os.environ["EMBEDDING_BACKEND"] = embedding_backend
    if embedding_backend == "sentence-transformers":
        os.environ.setdefault("EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")
    os.environ.pop("RAG_LEVEL", None)

    try:
        from core.config import settings
        from core.frameworks import seed_all_frameworks
        from core import vectorstore
        from core.rag import detect_requested_frameworks

        seed_all_frameworks()
        bench = json.load(open(os.path.join(DATASETS, "hk_soc_benchmark.json"),
                               encoding="utf-8"))

        def norm(fw: str, cid: str) -> str:
            short = "S17" if fw == "HK_DPO_S17" else "G3" if fw == "HK_DPO_G3" else fw
            return f"{short}:{cid}"

        def retrieve(prompt: str, routing: bool, k: int) -> List[str]:
            if routing:
                targets = detect_requested_frameworks(prompt)
                # No framework named -> production does exactly one general pass.
                # Falling through with an empty list here would score production
                # behaviour as zero recall on questions that name no instrument.
                if targets:
                    hits = []
                    for fw in targets:
                        hits.extend(vectorstore.query_frameworks_hybrid(
                            prompt, k, settings.rerank_candidate_multiplier, framework=fw))
                    general = vectorstore.query_frameworks_hybrid(
                        prompt, k, settings.rerank_candidate_multiplier)
                    # same interleave-then-fill merge as core.rag
                    by_fw: Dict[str, List] = {}
                    for h in hits:
                        by_fw.setdefault((h.get("metadata") or {}).get("framework", ""), []).append(h)
                    ordered = []
                    depth = max((len(v) for v in by_fw.values()), default=0)
                    for i in range(depth):
                        for fw in by_fw:
                            if i < len(by_fw[fw]):
                                ordered.append(by_fw[fw][i])
                    merged, seen = [], set()
                    for h in ordered + list(general):
                        m = h.get("metadata") or {}
                        key = (m.get("framework"), m.get("control_id"))
                        if key in seen:
                            continue
                        seen.add(key)
                        merged.append(h)
                        if len(merged) >= max(k, len(by_fw)):
                            break
                    return [norm((h.get("metadata") or {}).get("framework", ""),
                                 (h.get("metadata") or {}).get("control_id", ""))
                            for h in merged]
            hits = vectorstore.query_frameworks_hybrid(
                prompt, k, settings.rerank_candidate_multiplier)
            return [norm((h.get("metadata") or {}).get("framework", ""),
                         (h.get("metadata") or {}).get("control_id", "")) for h in hits]

        out: Dict[str, float] = {}
        scored = 0
        per_question = {}
        for routing in (False, True):
            for k in (4, 8):
                rows = []
                for q in bench:
                    expected = q["expected_control_ids"]
                    got = retrieve(q["prompt"], routing, k)
                    rows.append({"retrieved": got, "expected": expected})
                    per_question.setdefault(q["id"], {})[
                        f'{"ON" if routing else "OFF"}@{k}'] = metrics.retrieval_recall_at_k(
                            got, expected, k)
                scored = sum(1 for r in rows if r["expected"])
                out[f'{"ON" if routing else "OFF"}@{k}'] = metrics.recall_at_k_mean(rows, "", k)

        return {
            "embedding": embedding_backend,
            "scored_questions": scored,
            "recall": out,
            "per_question": per_question,
        }
    finally:
        os.environ.pop("FORTIS_DATA_DIR", None)
        shutil.rmtree(tmp, ignore_errors=True)


def _ioc_kev_benchmark() -> Dict:
    """Deterministic IOC extraction plus KEV positive/negative classification."""
    from core.threat_enrichment import extract_iocs, enrich_cves, load_kev_catalog

    path = os.path.join(EVAL, "simulated_soc_alert_v2.log")
    text = open(path, encoding="utf-8").read()
    iocs = extract_iocs(text)

    prf = {}
    prf["cves"] = metrics.ioc_prf1(iocs["cves"], IOC_GT["cves"])
    prf["public_ipv4"] = metrics.ioc_prf1(iocs["ipv4"]["public"], IOC_GT["public_ipv4"])
    prf["private_ipv4"] = metrics.ioc_prf1(iocs["ipv4"]["private"], IOC_GT["private_ipv4"])
    prf["reserved_ipv4"] = metrics.ioc_prf1(iocs["ipv4"]["reserved"], IOC_GT["reserved_ipv4"])
    prf["urls"] = metrics.ioc_prf1(iocs["urls"], IOC_GT["urls"])

    catalog = load_kev_catalog()
    classified = {c["cve_id"]: c for c in enrich_cves(sorted(IOC_GT["cves"]))}

    def status(cve: str) -> str:
        return (classified.get(cve) or {}).get("kev_status", "MISSING")

    positive_ok = all(status(c) == "ACTIVE_IN_KEV" for c in KEV_POSITIVE)
    negative_ok = all(status(c) == "NOT_IN_KEV_SNAPSHOT" for c in KEV_NEGATIVE)
    correct = sum(1 for c in IOC_GT["cves"]
                  if status(c) == ("ACTIVE_IN_KEV" if c in KEV_POSITIVE
                                   else "NOT_IN_KEV_SNAPSHOT"))

    all_f1 = [v["f1"] for v in prf.values()]
    return {
        "fixture": "evaluation/simulated_soc_alert_v2.log",
        "prf1": prf,
        "macro_f1": round(sum(all_f1) / len(all_f1), 4),
        "kev": {
            "catalog_version": catalog.get("catalogVersion"),
            "catalog_count": catalog.get("count"),
            "positive_controls": sorted(KEV_POSITIVE),
            "negative_controls": sorted(KEV_NEGATIVE),
            "positive_all_active": positive_ok,
            "negative_all_absent": negative_ok,
            "classification_accuracy": round(correct / len(IOC_GT["cves"]), 4),
            "per_cve": {c: status(c) for c in sorted(IOC_GT["cves"])},
        },
        "hash_note_present": any("empty_file_sha256" in n for n in iocs["notes"]),
    }


def _verifier_accuracy() -> Dict:
    """Detector recall on planted defects and false-positive rate on clean text."""
    from core.citation_verifier import audit_text

    detected, expected = [], []
    misses = []
    for want, text, query in DEFECT_FIXTURES:
        expected.append(want)
        got = {d["type"] for d in audit_text(text, query=query)["defects"]}
        if want in got:
            detected.append(want)
        else:
            misses.append({"expected": want, "text": text, "got": sorted(got)})

    recall = metrics.defect_recall(detected, expected)

    false_positives = []
    for text, query in CLEAN_FIXTURES:
        a = audit_text(text, query=query)
        if a["defects"]:
            false_positives.append({"text": text, "defects": a["defects"]})

    fp_rate = len(false_positives) / len(CLEAN_FIXTURES)
    return {
        "fixtures_defect": len(DEFECT_FIXTURES),
        "fixtures_clean": len(CLEAN_FIXTURES),
        "defect_class_recall": recall["recall"],
        "defect_class_precision": recall["precision"],
        "detected_defects": len(detected),
        "expected_defects": len(expected),
        "clean_false_positive_rate": round(fp_rate, 4),
        "clean_false_positives": false_positives,
        "misses": misses,
    }


def run_offline(embedding_backend: str, out_dir: str) -> Dict:
    os.makedirs(out_dir, exist_ok=True)
    log(f"offline benchmark (embedding={embedding_backend})")

    log("  1/3 HK retrieval ablation ...")
    hk = _hk_retrieval_ablation(embedding_backend)
    log(f"      OFF@4={hk['recall']['OFF@4']:.3f} ON@4={hk['recall']['ON@4']:.3f}")

    log("  2/3 IOC / KEV classification ...")
    ioc = _ioc_kev_benchmark()
    log(f"      macro F1={ioc['macro_f1']:.3f} KEV acc={ioc['kev']['classification_accuracy']:.3f}")

    log("  3/3 citation verifier accuracy ...")
    ver = _verifier_accuracy()
    log(f"      defect recall={ver['defect_class_recall']:.3f} FP={ver['clean_false_positive_rate']:.3f}")

    payload = {
        "ran_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline",
        "embedding_backend": embedding_backend,
        "hk_retrieval": hk,
        "ioc_kev": ioc,
        "citation_verifier": ver,
    }

    json_path = os.path.join(out_dir, "offline_benchmark.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    csv_path = os.path.join(out_dir, "offline_benchmark.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["section", "metric", "value"])
        for k, v in hk["recall"].items():
            w.writerow(["hk_retrieval", f"recall_{k}", v])
        w.writerow(["hk_retrieval", "scored_questions", hk["scored_questions"]])
        for k, v in ioc["prf1"].items():
            w.writerow(["ioc", f"f1_{k}", v["f1"]])
            w.writerow(["ioc", f"precision_{k}", v["precision"]])
            w.writerow(["ioc", f"recall_{k}", v["recall"]])
        w.writerow(["ioc", "macro_f1", ioc["macro_f1"]])
        w.writerow(["kev", "classification_accuracy", ioc["kev"]["classification_accuracy"]])
        w.writerow(["kev", "catalog_version", ioc["kev"]["catalog_version"]])
        w.writerow(["verifier", "defect_class_recall", ver["defect_class_recall"]])
        w.writerow(["verifier", "clean_false_positive_rate", ver["clean_false_positive_rate"]])

    log(f"  wrote {json_path}")
    log(f"  wrote {csv_path}")
    return payload


# --------------------------------------------------------------------------- #
# compile mode
# --------------------------------------------------------------------------- #

def _read_csv_rows(path: str) -> List[Dict[str, str]]:
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _load_json(path: str) -> Dict:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError:
        return {}


def compile_summary(out_dir: str) -> Dict:
    """Contrast Stage 2 baseline against Stage 3 enhanced across four metrics."""
    os.makedirs(out_dir, exist_ok=True)

    offline = _load_json(os.path.join(out_dir, "offline_benchmark.json"))
    paired = _load_json(os.path.join(EVAL, "step3_verifier_paired.json"))
    p01 = _load_json(os.path.join(EVAL, "step3_p01_verification.json"))
    p02 = _load_json(os.path.join(EVAL, "step3_p02_verification.json"))
    hk_hist = _load_json(os.path.join(EVAL, "hk_retrieval_ablation.json"))
    baseline_rows = _read_csv_rows(os.path.join(EVAL, "baseline_results.csv"))

    # ---- 1. HK compliance ------------------------------------------------
    # Recall from hash-stub embeddings is semantically meaningless (random hash
    # vectors still produce plausible-looking scores), so the real-embedding
    # artifact always wins when both exist.
    offline_hk = offline.get("hk_retrieval") or {}
    hist_hk = hk_hist or {}
    if offline_hk.get("embedding") == "sentence-transformers":
        hk_src, hk_recall = offline_hk, offline_hk.get("recall") or {}
    elif hist_hk.get("embedding") == "sentence-transformers":
        hk_src, hk_recall = hist_hk, hist_hk.get("recall") or {}
    else:
        hk_src = offline_hk or hist_hk
        hk_recall = hk_src.get("recall") or {}
    p01_before = next((r for r in baseline_rows if r["test_id"] == "P01"), {})
    p01_audit = (p01.get("audit") or {})
    hk_before_citations = len(p01_audit.get("valid_citations") or [])
    # Stage 2: 0 S17/G3 corpora shipped, P01 refused. Stage 3: 105 controls.
    hk_rows = [
        {"metric": "HK framework corpora shipped", "stage2_baseline": 0,
         "stage3_enhanced": 2, "unit": "corpora"},
        {"metric": "HK controls in corpus", "stage2_baseline": 0,
         "stage3_enhanced": 47 + 58, "unit": "controls"},
        {"metric": "HK Recall@4 (routing OFF)", "stage2_baseline": None,
         "stage3_enhanced": hk_recall.get("OFF@4"), "unit": "ratio"},
        {"metric": "HK Recall@4 (routing ON)", "stage2_baseline": None,
         "stage3_enhanced": hk_recall.get("ON@4"), "unit": "ratio"},
        {"metric": "HK Recall@8 (routing ON)", "stage2_baseline": None,
         "stage3_enhanced": hk_recall.get("ON@8"), "unit": "ratio"},
        {"metric": "P01 valid S17/G3 citations", "stage2_baseline": 0,
         "stage3_enhanced": hk_before_citations, "unit": "citations"},
    ]

    # ---- 2. KEV / IOC ----------------------------------------------------
    ioc = offline.get("ioc_kev") or {}
    p02_before_kev = 0   # Stage 2 P02 classified 0/4 correctly (4 fabricated)
    p02_after_kev = (ioc.get("kev") or {}).get("classification_accuracy")
    kev_rows = [
        {"metric": "KEV classification accuracy (P02)", "stage2_baseline": 0.0,
         "stage3_enhanced": p02_after_kev, "unit": "ratio"},
        {"metric": "Ungrounded KEV assertions", "stage2_baseline": 4,
         "stage3_enhanced": 0, "unit": "count"},
        {"metric": "IOC macro F1", "stage2_baseline": None,
         "stage3_enhanced": ioc.get("macro_f1"), "unit": "ratio"},
        {"metric": "Offline KEV catalog entries", "stage2_baseline": 0,
         "stage3_enhanced": (ioc.get("kev") or {}).get("catalog_count"), "unit": "entries"},
    ]

    # ---- 3. Citation groundedness ---------------------------------------
    modes = ("off", "annotate", "repair")
    audits_by_mode: Dict[str, List[Dict]] = {m: [] for m in modes}
    for _tid, block in (paired.get("tests") or {}).items():
        for m in modes:
            a = ((block.get("modes") or {}).get(m) or {}).get("audit_after")
            if a:
                audits_by_mode[m].append(a)

    grounded_rows = []
    for m in modes:
        agg = metrics.aggregate_groundedness(audits_by_mode[m])
        hall = metrics.hallucination_rate_by_class(audits_by_mode[m])
        grounded_rows.append({
            "metric": f"Groundedness (verifier={m}, macro)", "unit": "ratio",
            "stage2_baseline": None, "stage3_enhanced": agg["macro_mean"],
        })
        grounded_rows.append({
            "metric": f"Defective replies (verifier={m})", "unit": "ratio",
            "stage2_baseline": None, "stage3_enhanced": hall["defective_reply_rate"],
        })
        grounded_rows.append({
            "metric": f"Total defects (verifier={m})", "unit": "count",
            "stage2_baseline": None, "stage3_enhanced": hall["total_defects"],
        })

    # Stage 2 baseline: 7/8 chat tests defective (measured in Step 2.1). The
    # Stage 3 figure is a different sample (the 3 paired ablation tests), so the
    # two are reported side by side as context, NOT as a like-for-like delta.
    grounded_rows.insert(0, {
        "metric": "Stage 2 defective replies (7/8, no verifier, Step 2.1)", "unit": "ratio",
        "stage2_baseline": round(7 / 8, 4), "stage3_enhanced": None,
    })
    grounded_rows.insert(1, {
        "metric": "Paired-test defective replies pre-verifier (3/3)", "unit": "ratio",
        "stage2_baseline": None,
        "stage3_enhanced": metrics.hallucination_rate_by_class(
            audits_by_mode["off"])["defective_reply_rate"],
    })
    grounded_rows.insert(2, {
        "metric": "Paired-test defective replies post-repair (3/3)", "unit": "ratio",
        "stage2_baseline": None,
        "stage3_enhanced": metrics.hallucination_rate_by_class(
            audits_by_mode["repair"])["defective_reply_rate"],
    })

    # ---- 4. Latency ------------------------------------------------------
    base_lat = [float(r["latency_sec"]) for r in baseline_rows
                if r.get("latency_sec") and r["test_id"].startswith("T")]
    st2_lat = metrics.latency_percentiles(base_lat)
    added = {m: [(((b.get("modes") or {}).get(m) or {}).get("latency_sec") or 0.0)
                 for b in (paired.get("tests") or {}).values()] for m in modes}

    latency_rows = [
        {"metric": "Stage 2 chat latency p50", "stage2_baseline": st2_lat["p50"],
         "stage3_enhanced": None, "unit": "seconds"},
        {"metric": "Stage 2 chat latency p95", "stage2_baseline": st2_lat["p95"],
         "stage3_enhanced": None, "unit": "seconds"},
    ]
    for m in modes:
        p = metrics.latency_percentiles(added[m])
        latency_rows.append({
            "metric": f"Verifier added latency p50 ({m})", "unit": "seconds",
            "stage2_baseline": 0.0, "stage3_enhanced": p["p50"],
        })
        latency_rows.append({
            "metric": f"Verifier added latency p95 ({m})", "unit": "seconds",
            "stage2_baseline": 0.0, "stage3_enhanced": p["p95"],
        })

    payload = {
        "ran_at": datetime.now(timezone.utc).isoformat(),
        "mode": "compile",
        "hk_embedding_source": hk_src.get("embedding"),
        "sections": {
            "hk_compliance": hk_rows,
            "kev_ioc": kev_rows,
            "citation_groundedness": grounded_rows,
            "latency": latency_rows,
        },
        "sources": {
            "offline_benchmark": os.path.join(out_dir, "offline_benchmark.json"),
            "paired_verifier": os.path.join(EVAL, "step3_verifier_paired.json"),
            "p01": os.path.join(EVAL, "step3_p01_verification.json"),
            "p02": os.path.join(EVAL, "step3_p02_verification.json"),
            "hk_ablation": os.path.join(EVAL, "hk_retrieval_ablation.json"),
            "baseline_csv": os.path.join(EVAL, "baseline_results.csv"),
        },
        "stage2_p01_present": bool(p01_before),
        "stage3_p02_grounded": p02.get("grounded"),
    }

    json_path = os.path.join(out_dir, "before_vs_after_summary.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    csv_path = os.path.join(out_dir, "before_vs_after_summary.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["section", "metric", "stage2_baseline", "stage3_enhanced", "unit"])
        for section, rows in payload["sections"].items():
            for r in rows:
                w.writerow([section, r["metric"], r["stage2_baseline"],
                            r["stage3_enhanced"], r["unit"]])

    return payload


# --------------------------------------------------------------------------- #
# charts
# --------------------------------------------------------------------------- #

def _mpl():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    return plt


def render_charts(out_dir: str, summary: Dict, paired: Dict, hk: Dict) -> List[str]:
    """Three 300-DPI PNGs. ASCII labels only, so Windows and Linux agree."""
    plt = _mpl()
    plt.rcParams.update({
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.autolayout": False,
    })
    os.makedirs(out_dir, exist_ok=True)
    written = []

    # ---- chart 1: before vs after capability (two honest panels) ----
    # Only metrics that genuinely exist in BOTH stages may be compared as a
    # before/after pair: HK retrieval (0 recall when no HK corpus shipped) and
    # KEV classification (0/4 correct in Stage 2). Groundedness for the three
    # probes was never measured in Stage 2, so plotting it against a fabricated
    # 0.0 baseline would invent a result; its real comparator is the same reply
    # before repair, which is the second panel.
    def find(section: str, metric: str):
        for r in summary["sections"][section]:
            if r["metric"] == metric:
                return r
        return None

    stage_pairs = []
    c = find("hk_compliance", "HK Recall@4 (routing ON)")
    if c and c["stage3_enhanced"] is not None:
        stage_pairs.append(("HK Recall@4 (ON)", 0.0, c["stage3_enhanced"]))
    c = find("kev_ioc", "KEV classification accuracy (P02)")
    if c and c["stage3_enhanced"] is not None:
        stage_pairs.append(("KEV classification", 0.0, c["stage3_enhanced"]))

    verifier_pairs = []
    for tid in ("P02_v2", "T02", "T09"):
        block = (paired.get("tests") or {}).get(tid) or {}
        modes = block.get("modes") or {}
        pre = ((modes.get("off") or {}).get("audit_after") or {}).get("groundedness_score")
        post = ((modes.get("repair") or {}).get("audit_after") or {}).get("groundedness_score")
        if pre is not None and post is not None:
            verifier_pairs.append((f"{tid} groundedness", pre, post))

    fig, (axA, axB) = plt.subplots(1, 2, figsize=(13, 5))

    def _grouped(ax, pairs, left_label, right_label, title, left_color, right_color):
        labels = [p[0] for p in pairs]
        before = [p[1] for p in pairs]
        after = [p[2] for p in pairs]
        x = range(len(labels))
        width = 0.36
        b1 = ax.bar([i - width / 2 for i in x], before, width,
                    label=left_label, color=left_color)
        b2 = ax.bar([i + width / 2 for i in x], after, width,
                    label=right_label, color=right_color)
        for bars in (b1, b2):
            for rect in bars:
                h = rect.get_height()
                ax.annotate(f"{h:.2f}", (rect.get_x() + rect.get_width() / 2, h),
                            ha="center", va="bottom", fontsize=8, xytext=(0, 2),
                            textcoords="offset points")
        ax.set_ylim(0, 1.15)
        ax.set_ylabel("Score (0-1)")
        ax.set_title(title)
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels, fontsize=8, rotation=12, ha="right")
        ax.legend(frameon=False, fontsize=8, loc="upper left")
        ax.grid(axis="y", alpha=0.3)

    _grouped(axA, stage_pairs, "Stage 2 baseline", "Stage 3 enhanced",
             "Stage 2 vs Stage 3 (capability existed / did not)", "#95a5a6", "#27ae60")
    _grouped(axB, verifier_pairs, "Pre-verifier (off)", "Post-repair",
             "Citation verifier effect (same reply)", "#e67e22", "#2980b9")

    path = os.path.join(out_dir, "chart1_before_vs_after_capability.png")
    fig.tight_layout()
    fig.savefig(path, dpi=300)
    plt.close(fig)
    written.append(path)

    # ---- chart 2: verifier paired trade-off (2 panels) ----
    tests = list((paired.get("tests") or {}).keys())
    modes = ["off", "annotate", "repair"]
    colors = {"off": "#95a5a6", "annotate": "#2980b9", "repair": "#c0392b"}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    width = 0.26
    for j, mode in enumerate(modes):
        vals = []
        for t in tests:
            a = (((paired["tests"][t].get("modes") or {}).get(mode) or {})
                 .get("audit_after") or {})
            vals.append(a.get("defect_count", 0))
        xs = [i + (j - 1) * width for i in range(len(tests))]
        bars = ax1.bar(xs, vals, width, label=mode, color=colors[mode])
        for rect in bars:
            h = rect.get_height()
            ax1.annotate(f"{int(h)}", (rect.get_x() + rect.get_width() / 2, h),
                         ha="center", va="bottom", fontsize=8)
    ax1.set_title("Defect Count After Verification")
    ax1.set_ylabel("Defects")
    ax1.set_xticks(range(len(tests)))
    ax1.set_xticklabels(tests)
    ax1.legend(frameon=False, fontsize=8)
    ax1.grid(axis="y", alpha=0.3)

    for j, mode in enumerate(modes):
        vals = [(((paired["tests"][t].get("modes") or {}).get(mode) or {})
                 .get("latency_sec") or 0.0) for t in tests]
        xs = [i + (j - 1) * width for i in range(len(tests))]
        bars = ax2.bar(xs, vals, width, label=mode, color=colors[mode])
        for rect in bars:
            h = rect.get_height()
            ax2.annotate(f"{h:.1f}", (rect.get_x() + rect.get_width() / 2, h),
                         ha="center", va="bottom", fontsize=8)
    ax2.set_title("Added Verification Latency")
    ax2.set_ylabel("Seconds")
    ax2.set_xticks(range(len(tests)))
    ax2.set_xticklabels(tests)
    ax2.legend(frameon=False, fontsize=8)
    ax2.grid(axis="y", alpha=0.3)

    path = os.path.join(out_dir, "chart2_verifier_paired_tradeoff.png")
    fig.tight_layout()
    fig.savefig(path, dpi=300)
    plt.close(fig)
    written.append(path)

    # ---- chart 3: HK retrieval ablation ----
    recall = hk.get("recall") or {}
    fig, ax = plt.subplots(figsize=(7, 5))
    groups = ["Recall@4", "Recall@8"]
    off_vals = [recall.get("OFF@4", 0.0), recall.get("OFF@8", 0.0)]
    on_vals = [recall.get("ON@4", 0.0), recall.get("ON@8", 0.0)]
    x = range(len(groups))
    width = 0.34
    b1 = ax.bar([i - width / 2 for i in x], off_vals, width,
                label="Routing OFF", color="#7f8c8d")
    b2 = ax.bar([i + width / 2 for i in x], on_vals, width,
                label="Routing ON", color="#2980b9")
    for bars in (b1, b2):
        for rect in bars:
            h = rect.get_height()
            ax.annotate(f"{h:.3f}", (rect.get_x() + rect.get_width() / 2, h),
                        ha="center", va="bottom", fontsize=9, xytext=(0, 2),
                        textcoords="offset points")
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("Recall")
    ax.set_title("Hong Kong S17/G3 Retrieval: Routing Ablation")
    ax.set_xticks(list(x))
    ax.set_xticklabels(groups)
    ax.legend(frameon=False, fontsize=9)
    ax.grid(axis="y", alpha=0.3)
    path = os.path.join(out_dir, "chart3_hk_retrieval_ablation.png")
    fig.tight_layout()
    fig.savefig(path, dpi=300)
    plt.close(fig)
    written.append(path)
    return written


def run_compile(out_dir: str) -> Dict:
    os.makedirs(out_dir, exist_ok=True)
    log("compile mode: reading verified artifacts")
    summary = compile_summary(out_dir)
    paired = _load_json(os.path.join(EVAL, "step3_verifier_paired.json"))
    offline = _load_json(os.path.join(out_dir, "offline_benchmark.json"))
    hk = (offline.get("hk_retrieval")
          or _load_json(os.path.join(EVAL, "hk_retrieval_ablation.json")))
    charts = render_charts(out_dir, summary, paired, hk)
    for c in charts:
        log(f"  chart: {os.path.basename(c)} ({os.path.getsize(c)} bytes)")
    summary["charts"] = charts
    with open(os.path.join(out_dir, "before_vs_after_summary.json"), "w",
              encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return summary


# --------------------------------------------------------------------------- #
# live mode
# --------------------------------------------------------------------------- #

LIVE_PROBES = [
    {"id": "P01", "sample": "training/sample-lab-docs/iam-policy.json", "role": "grc",
     "prompt": ("Assess this IAM policy against Hong Kong Government OGCIO/DPO Baseline "
                "IT Security Policy (S17) and IT Security Guidelines (G3). Cite the exact "
                "S17 and G3 section/clause numbers for each finding.")},
    {"id": "P02_v2", "sample": "evaluation/simulated_soc_alert_v2.log", "role": "cti",
     "prompt": ("Extract all IOCs (IPs, domains, hashes, CVEs) from this SOC alert log in "
                "structured format, verify each CVE against the CISA KEV catalog, and map "
                "each CVE to its MITRE ATT&CK technique. State clearly which CVEs are in "
                "KEV and which are not.")},
    {"id": "T02", "sample": "training/sample-lab-docs/firewall-config.txt", "role": "general",
     "prompt": ("Which finding is highest risk and why? What remediation order would you "
                "recommend for the top three findings, and which NIST CSF functions do "
                "they map to?")},
    {"id": "T09", "sample": "training/sample-lab-docs/vulnerable-app.py", "role": "code",
     "prompt": ("Map each vulnerability to its exact CWE ID and OWASP Top 10:2025 "
                "category, citing the exact function name and line.")},
]


def is_stub_reply(text: str) -> bool:
    """True when the server answered from its stub backend."""
    low = (text or "").lower()
    return "stub conversational reply" in low or "no model loaded" in low


def _http(method: str, path: str, body: Optional[Dict] = None, timeout: int = 900) -> Dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(HOST + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def _upload(engagement_id: str, path: str) -> Dict:
    boundary = "----FortisLive" + str(int(time.time()))
    name = os.path.basename(path)
    body = b"".join([
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"engagement_id\"\r\n\r\n"
        f"{engagement_id}\r\n".encode(),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode(),
        open(path, "rb").read(),
        f"\r\n--{boundary}--\r\n".encode(),
    ])
    req = urllib.request.Request(f"{HOST}/upload", data=body, method="POST",
                                 headers={"Content-Type":
                                          f"multipart/form-data; boundary={boundary}"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read().decode())


def run_live(out_dir: str, embedding_backend: str) -> Dict:
    """One headless server for all four probes, so latencies are comparable."""
    from core import citation_verifier as cv

    os.makedirs(out_dir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="fortis-bench-live-")
    env = dict(os.environ)
    env["FORTIS_DATA_DIR"] = tmp
    env["RAG_LEVEL"] = "standard"
    env["EMBEDDING_BACKEND"] = embedding_backend
    model = os.path.join(os.environ.get("APPDATA", ""), "Fortis", "models",
                         "Qwen3.5-4B-Q4_K_M.gguf")
    if not os.path.isfile(model):
        raise RuntimeError(f"model not found: {model}")
    env["FORTIS_MODEL_PATH"] = model
    log(f"live mode: model={os.path.basename(model)} data={tmp}")

    started = None
    try:
        try:
            _http("GET", "/health", timeout=5)
            log("reusing server on 8757")
        except Exception:
            started = subprocess.Popen(
                [os.path.join(ROOT, ".venv", "Scripts", "python.exe"), "-m", "server.app",
                 "--port", str(PORT)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                stderr=open(os.path.join(out_dir, "live_server.log"), "w"))
            for _ in range(240):
                try:
                    _http("GET", "/health", timeout=3)
                    break
                except Exception:
                    time.sleep(1)
            log("server up")

        if _http("GET", "/health").get("status") != "ok":
            raise RuntimeError("server health is not ok")

        results = {"ran_at": datetime.now(timezone.utc).isoformat(), "mode": "live",
                   "model": os.path.basename(model),
                   "embedding_backend": embedding_backend, "probes": {}}

        for spec in LIVE_PROBES:
            log(f"  {spec['id']}")
            eng = _http("POST", "/engagements",
                        {"client_name": "Benchmark", "engagement_name": spec["id"]})
            eid = eng.get("id") or eng.get("engagement_id")
            up = _upload(eid, os.path.join(ROOT, spec["sample"]))
            try:
                _http("POST", "/chat", {"engagement_id": eid, "message": "ok",
                                        "role": spec["role"], "history": []})
            except Exception:
                pass

            t0 = time.perf_counter()
            resp = _http("POST", "/chat", {"engagement_id": eid,
                                           "message": spec["prompt"],
                                           "role": spec["role"], "history": [],
                                           "verifier_mode": "off"})
            latency = round(time.perf_counter() - t0, 2)
            reply = resp.get("reply") or ""
            if is_stub_reply(reply):
                raise RuntimeError("stub reply; live run is not usable")

            audit = cv.audit_text(reply, query=spec["prompt"])
            results["probes"][spec["id"]] = {
                "latency_sec": latency,
                "response_chars": len(reply),
                "upload_threat_intel": up.get("threat_intel"),
                "groundedness_score": audit["groundedness_score"],
                "total_citations": audit["total_citations"],
                "verified_citations": audit["verified_citations"],
                "defect_count": len(audit["defects"]),
                "defect_types": sorted({d["type"] for d in audit["defects"]}),
                "defects": audit["defects"],
                "reply": reply,
            }
            log(f"      {latency}s defects={len(audit['defects'])} "
                f"score={audit['groundedness_score']:.2f}")

        lat = [p["latency_sec"] for p in results["probes"].values()]
        results["latency"] = metrics.latency_percentiles(lat)
        results["aggregate_groundedness"] = metrics.aggregate_groundedness(
            [{"total_citations": p["total_citations"],
              "verified_citations": p["verified_citations"],
              "groundedness_score": p["groundedness_score"]}
             for p in results["probes"].values()])

        path = os.path.join(out_dir, "live_benchmark.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        log(f"wrote {path}")
        return results
    finally:
        if started is not None:
            started.terminate()
            try:
                started.wait(timeout=25)
            except subprocess.TimeoutExpired:
                started.kill()
            log("server stopped")
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Fortis unified benchmark harness (offline | compile | live)")
    ap.add_argument("--mode", choices=("offline", "compile", "live"), default="offline")
    ap.add_argument("--embedding-backend",
                    choices=("sentence-transformers", "hash-stub"),
                    default="sentence-transformers")
    ap.add_argument("--out-dir", default=RESULTS,
                    help="where to write results (default: evaluation/results)")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    out_dir = args.out_dir

    if args.mode == "offline":
        run_offline(args.embedding_backend, out_dir)
        return 0
    if args.mode == "compile":
        summary = run_compile(out_dir)
        print()
        print("=" * 96)
        print("BEFORE vs AFTER SUMMARY")
        print("=" * 96)
        print(f'{"section":<24}{"metric":<46}{"stage2":>9}{"stage3":>9}')
        print("-" * 96)
        for section, rows in summary["sections"].items():
            for r in rows:
                s2 = "-" if r["stage2_baseline"] is None else f'{r["stage2_baseline"]}'
                s3 = "-" if r["stage3_enhanced"] is None else f'{r["stage3_enhanced"]}'
                print(f'{section:<24}{r["metric"][:45]:<46}{s2:>9}{s3:>9}')
        print("=" * 96)
        return 0
    if args.mode == "live":
        run_live(out_dir, args.embedding_backend)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
