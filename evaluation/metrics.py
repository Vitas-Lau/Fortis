"""Formal evaluation metrics for the Fortis benchmark suite.

Pure, deterministic functions with no I/O and no dependency on the app runtime,
so the same numbers can be recomputed in CI, in the report, and by hand. Every
function defines its behaviour on empty input rather than raising, because the
benchmark deliberately includes negative/edge cases that must be excluded from
means without breaking them.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional


def retrieval_recall_at_k(retrieved_ids: List[str], expected_ids: List[str],
                          k: int) -> Optional[float]:
    """Fraction of expected ids present in the top-k retrieved ids.

    Returns None when ``expected_ids`` is empty so negative/edge questions are
    excluded from a mean rather than counted as a perfect or zero score.
    Returns 0.0 when ``k <= 0`` and something was expected, because no evidence
    was returned.
    """
    expected = {e for e in (expected_ids or []) if e}
    if not expected:
        return None
    if k <= 0:
        return 0.0
    top = {r for r in (retrieved_ids or [])[:k] if r}
    return round(len(expected & top) / len(expected), 4)


def recall_at_k_mean(rows: List[Dict[str, object]], key: str, k: int) -> float:
    """Mean Recall@k over rows, skipping rows whose expected list is empty.

    ``rows`` items need ``retrieved`` and ``expected`` lists.
    """
    scores = []
    for row in rows or []:
        s = retrieval_recall_at_k(row.get("retrieved") or [], row.get("expected") or [], k)
        if s is not None:
            scores.append(s)
    if not scores:
        return 0.0
    return round(sum(scores) / len(scores), 4)


def citation_groundedness_rate(audit: Dict) -> float:
    """verified / total citations, or 1.0 when the reply cited nothing.

    A reply with no citations cannot be ungrounded, so it scores 1.0 by
    definition. Prefers an explicit score already computed by the verifier.
    """
    if not audit:
        return 1.0
    if isinstance(audit.get("groundedness_score"), (int, float)):
        return round(float(audit["groundedness_score"]), 4)
    total = int(audit.get("total_citations") or 0)
    if total == 0:
        return 1.0
    verified = int(audit.get("verified_citations") or 0)
    return round(max(0.0, min(1.0, verified / total)), 4)


def aggregate_groundedness(audits: List[Dict]) -> Dict[str, float]:
    """Macro mean over replies plus the micro pooled ratio.

    The two differ when replies contain different numbers of citations: the macro
    mean weights each reply equally, the micro ratio weights each citation. Both
    are reported because quoting only one can flatter a system that answers many
    trivial questions and fails on a few citation-dense ones.
    """
    audits = [a for a in (audits or []) if a is not None]
    if not audits:
        return {"macro_mean": 1.0, "micro_ratio": 1.0, "replies": 0,
                "total_citations": 0, "verified_citations": 0}
    per_reply = [citation_groundedness_rate(a) for a in audits]
    total = sum(int(a.get("total_citations") or 0) for a in audits)
    verified = sum(int(a.get("verified_citations") or 0) for a in audits)
    micro = 1.0 if total == 0 else max(0.0, min(1.0, verified / total))
    return {
        "macro_mean": round(sum(per_reply) / len(per_reply), 4),
        "micro_ratio": round(micro, 4),
        "replies": len(audits),
        "total_citations": total,
        "verified_citations": verified,
    }


def hallucination_rate_by_class(audits: List[Dict]) -> Dict:
    """Defective-reply rate, total defects, and a per-class breakdown.

    ``defective_reply_rate`` is the share of replies carrying at least one
    defect, which is the figure Stage 2 quoted (7/8 = 87.5%). Per-class counts
    let a fix be credited for removing one kind of error without hiding another.
    """
    audits = [a for a in (audits or []) if a is not None]
    classes: Dict[str, int] = {}
    defective = 0
    total_defects = 0
    for a in audits:
        defects = a.get("defects") or []
        if defects:
            defective += 1
        total_defects += len(defects)
        for d in defects:
            kind = (d or {}).get("type") or "unknown"
            classes[kind] = classes.get(kind, 0) + 1

    for known in ("withdrawn_id", "invented_id", "mislabelled_title",
                  "wrong_edition", "ungrounded_kev"):
        classes.setdefault(known, 0)

    rate = 0.0 if not audits else defective / len(audits)
    return {
        "replies": len(audits),
        "defective_replies": defective,
        "defective_reply_rate": round(rate, 4),
        "total_defects": total_defects,
        "by_class": dict(sorted(classes.items())),
    }


def ioc_prf1(extracted: Iterable[str], expected: Iterable[str]) -> Dict[str, float]:
    """Precision, recall and F1 for a set-valued extraction.

    Returns 1.0 for all three when both sides are empty: nothing was expected and
    nothing was produced, which is a correct outcome rather than an undefined one.
    """
    got = {str(x) for x in (extracted or []) if str(x).strip()}
    want = {str(x) for x in (expected or []) if str(x).strip()}

    if not got and not want:
        return {"precision": 1.0, "recall": 1.0, "f1": 1.0,
                "tp": 0, "fp": 0, "fn": 0}

    tp = len(got & want)
    fp = len(got - want)
    fn = len(want - got)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": tp, "fp": fp, "fn": fn,
    }


def _percentile(sorted_values: List[float], p: float) -> float:
    """Linear interpolation between closest ranks (the numpy default)."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    pos = (len(sorted_values) - 1) * (p / 100.0)
    lower = int(pos)
    upper = min(lower + 1, len(sorted_values) - 1)
    frac = pos - lower
    return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * frac


def latency_percentiles(values: List[float]) -> Dict[str, float]:
    """count/min/p50/p95/max/mean with linear interpolation between ranks."""
    clean = sorted(float(v) for v in (values or []) if v is not None)
    if not clean:
        return {"count": 0, "min": 0.0, "p50": 0.0, "p95": 0.0,
                "max": 0.0, "mean": 0.0}
    return {
        "count": len(clean),
        "min": round(clean[0], 4),
        "p50": round(_percentile(clean, 50), 4),
        "p95": round(_percentile(clean, 95), 4),
        "max": round(clean[-1], 4),
        "mean": round(sum(clean) / len(clean), 4),
    }


def defect_recall(detected: Iterable[str], expected: Iterable[str]) -> Dict[str, float]:
    """Recall of defect *classes* a detector found, plus its false-positive rate.

    Used to score the citation verifier itself: it must catch every planted
    defect class without flagging clean replies.
    """
    got = {str(x) for x in (detected or [])}
    want = {str(x) for x in (expected or [])}
    if not want and not got:
        return {"recall": 1.0, "precision": 1.0, "tp": 0, "fp": 0, "fn": 0}
    tp = len(got & want)
    fp = len(got - want)
    fn = len(want - got)
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    return {"recall": round(rec, 4), "precision": round(prec, 4),
            "tp": tp, "fp": fp, "fn": fn}
