"""Offline tests for the formal metrics library and the benchmark harness.

The metrics are the numbers that get quoted in the report, so their edge cases
are pinned here rather than trusted. The harness tests run the real CLI into a
temporary directory so they never touch evaluation/results.
"""
import csv
import json
import os
import subprocess
import sys

import pytest

from evaluation import metrics, run_benchmark as rb
from core.reports import threat_intel_section as tis

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# --------------------------------------------------------------------------- #
# metrics: retrieval recall
# --------------------------------------------------------------------------- #

def test_recall_at_k_basic():
    assert metrics.retrieval_recall_at_k(["a", "b", "c"], ["a", "b"], 2) == 1.0
    assert metrics.retrieval_recall_at_k(["a", "x", "b"], ["a", "b"], 2) == 0.5
    assert metrics.retrieval_recall_at_k(["x", "y"], ["a"], 2) == 0.0


def test_recall_at_k_empty_expected_returns_none():
    """Negative/edge questions must be excluded from a mean, not scored 0."""
    assert metrics.retrieval_recall_at_k(["a"], [], 4) is None


def test_recall_at_k_k_zero_is_zero_not_crash():
    assert metrics.retrieval_recall_at_k(["a"], ["a"], 0) == 0.0
    assert metrics.retrieval_recall_at_k(["a"], ["a"], -3) == 0.0


def test_recall_at_k_empty_retrieved():
    assert metrics.retrieval_recall_at_k([], ["a"], 4) == 0.0


def test_recall_at_k_mean_skips_none_rows():
    rows = [
        {"retrieved": ["a"], "expected": ["a"]},      # 1.0
        {"retrieved": ["b"], "expected": []},         # None -> skipped
        {"retrieved": [], "expected": ["c"]},         # 0.0
    ]
    assert metrics.recall_at_k_mean(rows, "", 4) == 0.5


def test_recall_at_k_mean_all_empty_is_zero():
    assert metrics.recall_at_k_mean([], "", 4) == 0.0


# --------------------------------------------------------------------------- #
# metrics: groundedness
# --------------------------------------------------------------------------- #

def test_groundedness_rate_uses_explicit_score():
    assert metrics.citation_groundedness_rate({"groundedness_score": 0.5}) == 0.5


def test_groundedness_rate_computes_ratio():
    assert metrics.citation_groundedness_rate(
        {"total_citations": 4, "verified_citations": 3}) == 0.75


def test_groundedness_rate_no_citations_is_one():
    assert metrics.citation_groundedness_rate({"total_citations": 0}) == 1.0
    assert metrics.citation_groundedness_rate({}) == 1.0


def test_aggregate_groundedness_macro_vs_micro():
    audits = [
        {"total_citations": 2, "verified_citations": 2},   # 1.0
        {"total_citations": 8, "verified_citations": 0},   # 0.0
    ]
    agg = metrics.aggregate_groundedness(audits)
    assert agg["macro_mean"] == 0.5                      # (1.0 + 0.0) / 2
    assert agg["micro_ratio"] == 0.2                     # 2 / 10
    assert agg["total_citations"] == 10
    assert agg["verified_citations"] == 2


def test_aggregate_groundedness_empty():
    agg = metrics.aggregate_groundedness([])
    assert agg["macro_mean"] == 1.0
    assert agg["replies"] == 0


# --------------------------------------------------------------------------- #
# metrics: hallucination classes
# --------------------------------------------------------------------------- #

def test_hallucination_rate_by_class_counts_per_class():
    audits = [
        {"defects": [{"type": "invented_id"}, {"type": "withdrawn_id"}]},
        {"defects": [{"type": "invented_id"}]},
        {"defects": []},
        {"defects": []},
    ]
    r = metrics.hallucination_rate_by_class(audits)
    assert r["replies"] == 4
    assert r["defective_replies"] == 2
    assert r["defective_reply_rate"] == 0.5
    assert r["total_defects"] == 3
    assert r["by_class"]["invented_id"] == 2
    assert r["by_class"]["withdrawn_id"] == 1
    # all known classes are always present, even at zero
    for cls in ("mislabelled_title", "wrong_edition", "ungrounded_kev"):
        assert cls in r["by_class"]


def test_hallucination_rate_empty():
    r = metrics.hallucination_rate_by_class([])
    assert r["defective_reply_rate"] == 0.0
    assert r["total_defects"] == 0


# --------------------------------------------------------------------------- #
# metrics: IOC P/R/F1
# --------------------------------------------------------------------------- #

def test_ioc_prf1_perfect():
    r = metrics.ioc_prf1(["a", "b"], ["a", "b"])
    assert (r["precision"], r["recall"], r["f1"]) == (1.0, 1.0, 1.0)
    assert r["tp"] == 2 and r["fp"] == 0 and r["fn"] == 0


def test_ioc_prf1_partial():
    r = metrics.ioc_prf1(["a", "b", "x"], ["a", "b", "y"])
    assert r["tp"] == 2 and r["fp"] == 1 and r["fn"] == 1
    assert r["precision"] == pytest.approx(0.6667, abs=1e-4)
    assert r["recall"] == pytest.approx(0.6667, abs=1e-4)
    assert r["f1"] == pytest.approx(0.6667, abs=1e-4)


def test_ioc_prf1_both_empty_is_one():
    r = metrics.ioc_prf1([], [])
    assert (r["precision"], r["recall"], r["f1"]) == (1.0, 1.0, 1.0)


def test_ioc_prf1_dedupes():
    r = metrics.ioc_prf1(["a", "a", "a"], ["a"])
    assert r["tp"] == 1 and r["fp"] == 0


# --------------------------------------------------------------------------- #
# metrics: latency percentiles
# --------------------------------------------------------------------------- #

def test_latency_percentiles_exact_math():
    # sorted [10, 20, 30, 40]: p50 interpolates between 20 and 30 -> 25
    r = metrics.latency_percentiles([40, 10, 30, 20])
    assert r["count"] == 4
    assert r["min"] == 10.0
    assert r["max"] == 40.0
    assert r["p50"] == 25.0
    assert r["p95"] == pytest.approx(38.5, abs=1e-6)
    assert r["mean"] == 25.0


def test_latency_percentiles_single_value():
    r = metrics.latency_percentiles([7.5])
    assert r["p50"] == 7.5 and r["p95"] == 7.5


def test_latency_percentiles_empty():
    r = metrics.latency_percentiles([])
    assert r["count"] == 0 and r["p50"] == 0.0


def test_latency_percentiles_matches_numpy():
    np = pytest.importorskip("numpy")
    values = [3.1, 9.4, 1.2, 5.5, 7.8, 2.0, 6.6]
    r = metrics.latency_percentiles(values)
    assert r["p50"] == pytest.approx(float(np.percentile(values, 50)), abs=1e-3)
    assert r["p95"] == pytest.approx(float(np.percentile(values, 95)), abs=1e-3)


# --------------------------------------------------------------------------- #
# metrics: verifier defect recall
# --------------------------------------------------------------------------- #

def test_defect_recall():
    r = metrics.defect_recall(["a", "b"], ["a", "b", "c"])
    assert r["tp"] == 2 and r["fn"] == 1 and r["fp"] == 0
    assert r["recall"] == pytest.approx(0.6667, abs=1e-4)


# --------------------------------------------------------------------------- #
# threat_intel_section: singular/plural
# --------------------------------------------------------------------------- #

class _Summary:
    def __init__(self, counts):
        self.ioc_counts = counts
        self.cves = []


@pytest.mark.parametrize("counts,expected", [
    ({"cves": 1}, "1 CVE"),
    ({"cves": 2}, "2 CVEs"),
    ({"hashes": 1}, "1 hash"),
    ({"hashes": 3}, "3 hashes"),
    ({"ipv4": 1}, "1 IPv4 address"),
    ({"ipv4": 5}, "5 IPv4 addresses"),
    ({"domains": 1}, "1 domain"),
    ({"urls": 1}, "1 URL"),
])
def test_ioc_line_singular_plural(counts, expected):
    line = tis.ioc_line(_Summary(counts))
    assert expected in line
    assert "1 CVEs" not in line
    assert "1 hashs" not in line


def test_ioc_line_empty():
    assert tis.ioc_line(_Summary({})) == "Extracted indicators: none"


# --------------------------------------------------------------------------- #
# CLI argument parsing and the stub guard
# --------------------------------------------------------------------------- #

def test_cli_accepts_all_modes():
    ap = rb.build_parser()
    for mode in ("offline", "compile", "live"):
        assert ap.parse_args(["--mode", mode]).mode == mode


def test_cli_defaults():
    args = rb.build_parser().parse_args([])
    assert args.mode == "offline"
    assert args.embedding_backend == "sentence-transformers"
    assert args.out_dir.endswith("results")


def test_cli_rejects_unknown_mode():
    with pytest.raises(SystemExit):
        rb.build_parser().parse_args(["--mode", "bogus"])


@pytest.mark.parametrize("text,expected", [
    ("This is a stub conversational reply from Fortis (no model loaded).", True),
    ("no model loaded", True),
    ("Apache Log4j2 is actively exploited.", False),
    ("", False),
])
def test_stub_guard_detects_stub_replies(text, expected):
    assert rb.is_stub_reply(text) is expected


# --------------------------------------------------------------------------- #
# CLI end-to-end into a temp dir
# --------------------------------------------------------------------------- #

def _run(args, tmp):
    env = dict(os.environ)
    env["EMBEDDING_BACKEND"] = "hash-stub"
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "evaluation", "run_benchmark.py")] + args
        + ["--out-dir", str(tmp)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)


def test_offline_mode_writes_valid_outputs(tmp_path):
    proc = _run(["--mode", "offline", "--embedding-backend", "hash-stub"], tmp_path)
    assert proc.returncode == 0, proc.stderr[-2000:]

    data = json.loads((tmp_path / "offline_benchmark.json").read_text(encoding="utf-8"))
    assert data["mode"] == "offline"
    assert data["embedding_backend"] == "hash-stub"
    for section in ("hk_retrieval", "ioc_kev", "citation_verifier"):
        assert section in data

    # IOC and verifier results are embedding-independent, so these are exact.
    assert data["ioc_kev"]["macro_f1"] == 1.0
    assert data["ioc_kev"]["kev"]["classification_accuracy"] == 1.0
    assert data["ioc_kev"]["kev"]["positive_all_active"] is True
    assert data["ioc_kev"]["kev"]["negative_all_absent"] is True
    assert data["citation_verifier"]["defect_class_recall"] == 1.0
    assert data["citation_verifier"]["clean_false_positive_rate"] == 0.0

    with open(tmp_path / "offline_benchmark.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows and {"section", "metric", "value"} == set(rows[0])


def test_compile_mode_writes_summary_and_charts(tmp_path):
    # compile consumes the offline artifact, so produce it first
    assert _run(["--mode", "offline", "--embedding-backend", "hash-stub"],
                tmp_path).returncode == 0
    proc = _run(["--mode", "compile"], tmp_path)
    assert proc.returncode == 0, proc.stderr[-2000:]

    summary = json.loads(
        (tmp_path / "before_vs_after_summary.json").read_text(encoding="utf-8"))
    assert summary["mode"] == "compile"
    for section in ("hk_compliance", "kev_ioc", "citation_groundedness", "latency"):
        assert summary["sections"][section], f"{section} is empty"

    with open(tmp_path / "before_vs_after_summary.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    assert set(rows[0]) == {"section", "metric", "stage2_baseline",
                            "stage3_enhanced", "unit"}

    for name in ("chart1_before_vs_after_capability.png",
                 "chart2_verifier_paired_tradeoff.png",
                 "chart3_hk_retrieval_ablation.png"):
        p = tmp_path / name
        assert p.is_file(), f"{name} missing"
        assert p.stat().st_size > 10_000, f"{name} looks empty"
        # PNG magic bytes, so a truncated/zero file cannot pass
        assert p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_compile_honours_no_fabricated_baselines(tmp_path):
    """HK/KEV have real Stage 2 zeros; groundedness probes must not."""
    assert _run(["--mode", "offline", "--embedding-backend", "hash-stub"],
                tmp_path).returncode == 0
    assert _run(["--mode", "compile"], tmp_path).returncode == 0
    summary = json.loads(
        (tmp_path / "before_vs_after_summary.json").read_text(encoding="utf-8"))

    hk = {r["metric"]: r for r in summary["sections"]["hk_compliance"]}
    assert hk["HK framework corpora shipped"]["stage2_baseline"] == 0

    grounded = {r["metric"]: r for r in summary["sections"]["citation_groundedness"]}
    stage2_row = grounded["Stage 2 defective replies (7/8, no verifier, Step 2.1)"]
    # the Stage 2 figure must not be paired with a Stage 3 number from a
    # different sample; it stands alone
    assert stage2_row["stage2_baseline"] == 0.875
    assert stage2_row["stage3_enhanced"] is None
