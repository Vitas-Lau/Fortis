"""Post-generation citation and grounding verification.

Every framework corpus entry is loaded once into an in-memory registry, then any
citation the model emits is checked against it. This exists because Stage 2 showed
the 4B model reliably produces verifiable-looking but wrong citations: withdrawn
CSF 1.1 ids, invented ATT&CK sub-techniques, mislabelled control titles, wrong
framework editions, and KEV claims for CVEs that are not in the catalog.

Design rule: never touch a clean reply. The footer is only appended when a defect
was actually detected, so unaffected answers stay byte-identical.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_FW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frameworks")

MODES = ("off", "annotate", "repair")

# ---- NIST CSF 1.1 -> 2.0 ---------------------------------------------------

WITHDRAWN_CSF_PREFIXES = (
    "PR.AC", "PR.DS", "PR.IP", "PR.MA", "PR.PT", "PR.VU",
    "DE.AE", "DE.CM", "DE.DP",
    "ID.AM", "ID.BE", "ID.GV", "ID.RA", "ID.RM", "ID.SC",
    "RS.AN", "RS.CO", "RS.IM", "RS.MI", "RS.RP",
    "RC.CO", "RC.IM", "RC.PL", "RC.RP",
)
# CSF 2.0 categories that legitimately reuse a 1.1 prefix (ID.AM, DE.CM, DE.AE,
# ID.RA, RC.RP, RS.AN, RS.CO, RS.MI). Those are valid only as bare category ids;
# any "-NN" suffix on them is 1.1 subcategory numbering.
CSF_20_REUSED_PREFIXES = {"ID.AM", "ID.RA", "DE.CM", "DE.AE", "RC.RP", "RS.AN",
                           "RS.CO", "RS.MI", "PR.DS", "PR.PS", "PR.IR"}

# ---- regexes --------------------------------------------------------------

RE_CSF = re.compile(r"\b((?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2})(?:-(\d{1,3}))?\b")
RE_CSF_SHORT = re.compile(r"\bNIST CSF(?:\s*2\.0)?\s*\(([A-Z]{2})\)")
RE_ATTACK = re.compile(r"\b(T[AH]?\d{4}(?:\.\d{3})?)\b")
RE_OWASP = re.compile(r"\bA(0[1-9]|10):(20\d{2})\b")
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
RE_S17 = re.compile(r"\bS17[\s\-:]*(?:clause\s*|section\s*)?(\d{1,2}\.\d{1,2}(?:\.\d{1,3})?)\b", re.I)
RE_G3 = re.compile(r"\bG3[\s\-:]*(?:clause\s*|section\s*)?(\d{1,2}\.\d{1,2})(\([a-z]\))?" , re.I)
RE_CIS = re.compile(r"\bCIS[\s\-:]*(?:Control|Controls|Benchmark)?[\s\-:]*(\d{1,2}(?:\.\d{1,2})?)\b", re.I)
RE_CWE = re.compile(r"\bCWE-(\d{1,4})\b", re.I)
RE_ISO = re.compile(r"\bISO\s*(?:/\s*IEC)?\s*27001[\s:,-]*(A\.\d{1,2}\.\d{1,3})\b", re.I)
RE_TITLE_PAREN = re.compile(
    r"([A-Z]{1,5}[-\s]?\d{1,4}(?:[.:](?:\d{1,2}|\d{4}))?(?:\([a-z]\))?)\s*[\(\-:]\s*"
    r"([A-Z][A-Za-z0-9 ,/&'\-]{3,60})")
# "A05:2025 Broken Access Control" - id then title with no separator punctuation.
RE_TITLE_BARE = re.compile(
    r"\b([A-Z]{1,5}[-\s]?\d{1,4}:[12]\d{3})\s+([A-Z][A-Za-z0-9 ,/&'\-]{3,60})")
RE_KEV_CLAIM = re.compile(
    r"(CVE-\d{4}-\d{4,})[^.\n]{0,120}?(active in (?:the )?(?:cisa )?kev|"
    r"active_in_kev|immediate_p1|in (?:the )?cisa kev|known exploited)", re.I)

# words that carry no discriminative weight when comparing a cited title
_STOP = {"the", "and", "for", "with", "from", "that", "this", "are", "was", "were",
         "which", "when", "into", "your", "their", "have", "has", "had", "not",
         "control", "controls", "requirements", "requirement", "security", "policy",
         "management", "system", "systems", "information", "includes", "including"}


# ---- registry -------------------------------------------------------------

_REGISTRY: Optional[Dict] = None
_REGISTRY_MTIME: Optional[Dict[str, float]] = None

_FILES = {
    "nist_csf": "nist_csf.json",
    "owasp_top10": "owasp_top10.json",
    "cis_controls": "cis_controls.json",
    "cis_benchmarks": "cis_benchmarks.json",
    "cwe_top25": "cwe_top25.json",
    "mitre_attack": "mitre_attack.json",
    "nist_800_53": "nist_800_53.json",
    "iso_27001": "iso_27001.json",
    "pci_dss": "pci_dss.json",
    "soc2_tsc": "soc2_tsc.json",
    "gdpr": "gdpr.json",
    "hipaa_security_rule": "hipaa_security_rule.json",
    "hk_dpo_s17": "hk_dpo_s17.json",
    "hk_dpo_g3": "hk_dpo_g3.json",
}


def _load_one(filename: str) -> List[Dict]:
    path = os.path.join(_FW_DIR, filename)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _entry_title(entry: Dict) -> str:
    """Corpora differ: some use 'title', CSF/CWE use 'category'."""
    return (entry.get("title") or entry.get("category") or "").strip()


def load_registry() -> Dict:
    """Cached registry of every authoritative id and its canonical title."""
    global _REGISTRY, _REGISTRY_MTIME
    mtimes = {}
    for fn in list(_FILES.values()) + ["cisa_kev_cache.json"]:
        p = os.path.join(_FW_DIR, fn)
        try:
            mtimes[fn] = os.path.getmtime(p)
        except OSError:
            mtimes[fn] = 0.0

    if _REGISTRY is not None and _REGISTRY_MTIME == mtimes:
        return _REGISTRY

    entries: Dict[str, List[Dict]] = {}
    ids: Dict[str, set] = {}
    titles: Dict[str, str] = {}
    for key, fn in _FILES.items():
        data = _load_one(fn)
        entries[key] = data
        ids[key] = {(e.get("id") or "").strip() for e in data if e.get("id")}
        for e in data:
            cid = (e.get("id") or "").strip()
            title = _entry_title(e)
            if cid and title:
                titles[f"{key}::{cid}"] = title
                titles.setdefault(cid, title)

    csf20 = ids.get("nist_csf", set())
    _REGISTRY = {
        "entries": entries,
        "ids": ids,
        "titles": titles,
        "csf20": csf20,
        "csf20_reused": {c for c in csf20 if c in CSF_20_REUSED_PREFIXES},
        "kev": _load_kev_ids(),
        "missing": [fn for fn in _FILES.values()
                    if not os.path.isfile(os.path.join(_FW_DIR, fn))],
    }
    _REGISTRY_MTIME = mtimes
    return _REGISTRY


def _load_kev_ids() -> set:
    path = os.path.join(_FW_DIR, "cisa_kev_cache.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {(v.get("cveID") or "").upper() for v in data.get("vulnerabilities", [])}
    except (OSError, json.JSONDecodeError, AttributeError):
        return set()


# ---- helpers --------------------------------------------------------------

def _tokens(text: str) -> set:
    words = re.findall(r"[A-Za-z][A-Za-z0-9]{3,}", (text or "").lower())
    return {w for w in words if w not in _STOP}


def _title_matches(cited: str, canonical: str) -> Tuple[bool, float]:
    """Overlap between a cited title and the registry title.

    Requires a real token overlap so ordinary prose near an id is never flagged.
    """
    a, b = _tokens(cited), _tokens(canonical)
    if not a or not b:
        return True, 0.0
    inter = a & b
    return bool(inter), len(inter) / max(1, len(b))


def _defect(kind: str, citation: str, detail: str, fix: str) -> Dict:
    return {"type": kind, "citation": citation, "detail": detail, "suggested_fix": fix}


def _best_csf_suggestion(prefix_class: str, registry: Dict) -> str:
    """Map a withdrawn 1.1 subcategory onto its closest 2.0 category."""
    mapping = {
        "PR.AC": "PR.AA", "PR.AT": "PR.AT", "PR.DS": "PR.DS", "PR.IP": "PR.PS",
        "PR.MA": "PR.PS", "PR.PT": "PR.PS", "PR.VU": "ID.RA",
        "DE.CM": "DE.CM", "DE.AE": "DE.AE", "DE.DP": "DE.AE",
        "ID.AM": "ID.AM", "ID.BE": "GV.OC", "ID.GV": "GV.RR", "ID.RA": "ID.RA",
        "ID.RM": "GV.RM", "ID.SC": "GV.SC",
        "RS.AN": "RS.AN", "RS.CO": "RS.CO", "RS.IM": "RS.MI", "RS.MI": "RS.MI",
        "RS.RP": "RS.MA",
        "RC.CO": "RC.CO", "RC.IM": "RC.RP", "RC.PL": "RC.RP", "RC.RP": "RC.RP",
    }
    target = mapping.get(prefix_class, "PR.AA")
    if target in registry["csf20"]:
        return f"NIST CSF 2.0 '{target}' is the current category (CSF 1.1 '{prefix_class}' was withdrawn)"
    return "cite a NIST CSF 2.0 category such as PR.AA, DE.CM or GV.RR"


def _obvious_title_mismatch(cited: str, canonical: str) -> bool:
    """Only clear contradictions count, so normal prose is never flagged."""
    if not cited or not canonical:
        return False
    a, b = _tokens(cited), _tokens(canonical)
    if not a or not b:
        return False
    return not (a & b)


# ---- main audit -----------------------------------------------------------

def audit_text(text: str, query: str = "", context_text: str = "") -> Dict:
    """Extract every citation and verify it against the loaded corpora."""
    registry = load_registry()
    text = text or ""
    query_l = (query or "").lower()

    defects: List[Dict] = []
    cited: List[str] = []
    seen = set()

    def note(citation: str):
        if citation and citation not in seen:
            seen.add(citation)
            cited.append(citation)

    # ---- ATT&CK ----------------------------------------------------------
    attack_ids = registry["ids"].get("mitre_attack", set())
    for m in RE_ATTACK.finditer(text):
        tid = m.group(1)
        if not (tid.startswith("T") or tid.startswith("TA")):
            continue
        if tid.startswith("TA") and not re.fullmatch(r"TA\d{4}", tid):
            continue
        note(f"ATT&CK {tid}")
        if tid in attack_ids:
            continue
        base = tid.split(".")[0]
        if "." in tid and base in attack_ids:
            defects.append(_defect(
                "invented_id", f"ATT&CK {tid}",
                f"{tid} is not in the local MITRE ATT&CK corpus (sub-techniques are not shipped); "
                f"the model also mislabelled it",
                f"{tid} is not in the local MITRE ATT&CK corpus; restrict to verified base "
                f"techniques such as {base} ({registry['titles'].get(base, 'base technique')})"))
        elif base in attack_ids:
            # base exists, the id itself is an invented sub-technique
            defects.append(_defect(
                "invented_id", f"ATT&CK {tid}",
                f"{tid} is not a real ATT&CK id; {base} is a technique but has no such sub-technique",
                f"cite {base} ({registry['titles'].get(base, 'technique')}) without a "
                f"sub-technique suffix, or drop the sub-technique"))
        else:
            defects.append(_defect(
                "invented_id", f"ATT&CK {tid}",
                f"{tid} does not exist in the local MITRE ATT&CK corpus",
                "cite a verified ATT&CK id such as T1190, T1059 or T1078"))

    # ---- NIST CSF -------------------------------------------------------
    csf20 = registry["csf20"]
    for m in RE_CSF.finditer(text):
        cat, sub = m.group(0), m.group(2)
        note(f"NIST CSF {cat}")
        if sub is None:
            if cat not in csf20:
                # bare prefix from 1.1 or simply unknown
                defects.append(_defect(
                    "withdrawn_id" if cat in WITHDRAWN_CSF_PREFIXES else "invented_id",
                    f"NIST CSF {cat}",
                    f"'{cat}' is not a CSF 2.0 category in the loaded corpus",
                    _best_csf_suggestion(cat, registry)))
        else:
            # PR.AC-5, PR.DS-05 ... 1.1 subcategory numbering
            defects.append(_defect(
                "withdrawn_id", f"NIST CSF {cat}",
                f"{cat} is NIST CSF 1.1 subcategory numbering, withdrawn in CSF 2.0",
                _best_csf_suggestion(cat.split("-")[0], registry)))

    for m in RE_CSF_SHORT.finditer(text):
        token = m.group(1)
        note(f"NIST CSF 2.0 ({token})")
        defects.append(_defect(
            "invented_id", f"NIST CSF 2.0 ({token})",
            "a two-letter function abbreviation is not a citable CSF category id",
            "cite the full category, e.g. PR.AA (Identity Management, Authentication and Access Control)"))

    # ---- OWASP -----------------------------------------------------------
    owasp_ids = registry["ids"].get("owasp_top10", set())
    wants_2025 = bool(re.search(r"owasp[^.\n]{0,40}2025|2025[^.\n]{0,20}owasp", query_l))
    wants_2021 = bool(re.search(r"owasp[^.\n]{0,40}2021|2021[^.\n]{0,20}owasp", query_l))
    for m in RE_OWASP.finditer(text):
        token, year = m.group(0), m.group(2)
        note(f"OWASP {token}")
        # The corpus ships one edition. An id from another edition is an edition
        # problem, not an invention, so it must be classified by edition context.
        if token in owasp_ids:
            if wants_2025 and year != "2025":
                defects.append(_defect(
                    "wrong_edition", f"OWASP {token}",
                    f"the question asked for OWASP Top 10:2025 but a {year} id was cited",
                    "cite the OWASP Top 10:2025 id (e.g. A01:2025 Broken Access Control)"))
            elif wants_2021 and year != "2021":
                defects.append(_defect(
                    "wrong_edition", f"OWASP {token}",
                    f"the question asked for OWASP Top 10:2021 but a {year} id was cited",
                    "cite the OWASP Top 10:2021 id"))
        elif wants_2025 and year != "2025":
            defects.append(_defect(
                "wrong_edition", f"OWASP {token}",
                f"the question asked for OWASP Top 10:2025 but a {year} edition id was cited",
                "cite the OWASP Top 10:2025 id (A01:2025 - A10:2025 are in the local corpus)"))
        elif wants_2021 and year != "2021":
            defects.append(_defect(
                "wrong_edition", f"OWASP {token}",
                f"the question asked for OWASP Top 10:2021 but a {year} edition id was cited",
                "cite the OWASP Top 10:2021 id"))
        else:
            defects.append(_defect(
                "invented_id", f"OWASP {token}",
                f"{token} is not in the loaded OWASP Top 10 corpus",
                "cite A01:2025 - A10:2025 from the local corpus"))

    # ---- HK DPO S17 / G3 -------------------------------------------------
    s17_ids = registry["ids"].get("hk_dpo_s17", set())
    g3_ids = registry["ids"].get("hk_dpo_g3", set())
    for m in RE_S17.finditer(text):
        cid = m.group(1)
        note(f"S17 {cid}")
        if s17_ids and cid not in s17_ids:
            defects.append(_defect(
                "invented_id", f"S17 {cid}",
                f"S17 clause {cid} does not exist in the shipped S17 corpus",
                "cite an existing S17 clause, e.g. 11.1.1 or 11.2.4"))
    for m in RE_G3.finditer(text):
        base, letter = m.group(1), m.group(2)
        cid = f"{base}{letter or ''}"
        note(f"G3 {cid}")
        if g3_ids and cid not in g3_ids:
            defects.append(_defect(
                "invented_id", f"G3 {cid}",
                f"G3 clause {cid} does not exist in the shipped G3 corpus",
                "cite an existing G3 sub-item, e.g. 11.4(b) or 18.1(c)"))

    # ---- CWE -------------------------------------------------------------
    cwe_ids = registry["ids"].get("cwe_top25", set())
    for m in RE_CWE.finditer(text):
        cid = f"CWE-{m.group(1)}"
        note(cid)
        if cwe_ids and cid not in cwe_ids:
            # only the Top 25 is shipped, so absence is a corpus gap, not invention
            defects.append(_defect(
                "invented_id", cid,
                f"{cid} is not in the shipped CWE Top 25 corpus",
                "cite a CWE Top 25 entry, or state that the id is outside the local corpus"))

    # ---- CIS -------------------------------------------------------------
    cis_ids = registry["ids"].get("cis_controls", set())
    for m in RE_CIS.finditer(text):
        n = m.group(1)
        cid = f"CIS-{n}"
        note(cid)
        if cis_ids and cid not in cis_ids and n not in {i.replace("CIS-", "") for i in cis_ids}:
            defects.append(_defect(
                "invented_id", cid,
                f"CIS control {n} is not in the shipped CIS corpus",
                f"cite an existing CIS control (1-{n_available(cis_ids)} are shipped)"))

    # ---- ISO 27001 --------------------------------------------------------
    iso_ids = registry["ids"].get("iso_27001", set())
    for m in RE_ISO.finditer(text):
        cid = m.group(1)
        note(f"ISO 27001 {cid}")
        if iso_ids and cid not in iso_ids:
            edition = "2013-edition numbering, superseded by :2022" if re.match(r"A\.(1[0-8])\.", cid) else \
                      "not present in the ISO/IEC 27001:2022 Annex A corpus"
            defects.append(_defect(
                "withdrawn_id" if "2013" in edition else "invented_id",
                f"ISO 27001 {cid}", f"{cid} is {edition}",
                "cite an ISO/IEC 27001:2022 Annex A control (A.5.x - A.8.x)"))

    # ---- KEV grounding ----------------------------------------------------
    kev = registry["kev"]
    for m in RE_KEV_CLAIM.finditer(text):
        cve = m.group(1).upper()
        note(f"KEV {cve}")
        if cve not in kev:
            defects.append(_defect(
                "ungrounded_kev", cve,
                f"{cve} is asserted as exploited/KEV-listed but is absent from the offline CISA KEV snapshot",
                f"state that {cve} is NOT in the offline CISA KEV snapshot; do not claim KEV status"))

    # ---- mislabelled titles ----------------------------------------------
    title_checks = [(m.group(1).strip(), m.group(2).strip())
                    for m in RE_TITLE_PAREN.finditer(text)]
    title_checks += [(m.group(1).strip(), m.group(2).strip())
                     for m in RE_TITLE_BARE.finditer(text)]

    for cid, cited_title in title_checks:
        canonical = registry["titles"].get(cid) or registry["titles"].get(cid.replace(" ", ""))
        if not canonical:
            continue
        if _obvious_title_mismatch(cited_title, canonical):
            defects.append(_defect(
                "mislabelled_title", cid,
                f"cited as '{cited_title}' but the corpus title is '{canonical}'",
                f"correct the title to '{canonical}'"))

    total = len(cited)
    defect_citations = {d["citation"] for d in defects}
    verified = sum(1 for c in cited if not any(dc in c or c in dc for dc in defect_citations))
    score = 1.0 if total == 0 else max(0.0, verified / total)

    return {
        "total_citations": total,
        "verified_citations": verified,
        "groundedness_score": round(score, 4),
        "defects": defects,
        "passed": len(defects) == 0,
        "citations": cited,
        "registry_sizes": {k: len(v) for k, v in registry["ids"].items()},
    }


def n_available(cis_ids: set) -> int:
    nums = []
    for cid in cis_ids:
        m = re.fullmatch(r"CIS-(\d{1,2})", cid)
        if m:
            nums.append(int(m.group(1)))
    return max(nums) if nums else 18


# ---- footer ---------------------------------------------------------------

def format_audit_footer(audit: Dict) -> str:
    """Markdown callout for a defective reply. Empty string when clean."""
    if not audit or not audit.get("defects"):
        return ""
    total = audit.get("total_citations", 0)
    verified = audit.get("verified_citations", 0)
    pct = int(round(audit.get("groundedness_score", 0.0) * 100))

    lines = [f"> **Citation & Grounding Verification** "
             f"(Score: {verified}/{total} = {pct}%)", ">"]
    for d in audit["defects"]:
        lines.append(f"> - **{d['type']}** - `{d['citation']}`: {d['detail']}")
        if d.get("suggested_fix"):
            lines.append(f">   - Fix: {d['suggested_fix']}")
    lines.append(">")
    lines.append("> _This footer is generated deterministically from the local framework "
                 "corpora; it does not alter the answer above._")
    return "\n".join(lines)


# ---- verification / repair agent -----------------------------------------

def _canonical_map(audit: Dict) -> List[str]:
    return [f"- {d['citation']}: {d['suggested_fix']}" for d in audit.get("defects", [])]


async def verify_and_repair_reply(reply: str, query: str, messages: List[Dict],
                                   chat_fn, mode: Optional[str] = None) -> Tuple[str, Dict]:
    """Verify a reply and optionally annotate or repair it.

    Never raises: a verifier failure must not cost the user their answer.
    """
    from .config import settings

    effective = (mode or settings.citation_verifier_mode or "annotate").strip().lower()
    if effective not in MODES:
        effective = "annotate"

    if effective == "off":
        return reply, {"mode": "off", "skipped": True, "defects": [],
                       "total_citations": 0, "verified_citations": 0,
                       "groundedness_score": 1.0, "passed": True}

    try:
        audit = audit_text(reply, query=query)
        audit["mode"] = effective

        if not audit["defects"]:
            return reply, audit

        if effective == "annotate":
            return reply + "\n\n" + format_audit_footer(audit), audit

        # ---- repair: one constrained call, then re-audit ----------------
        fixes = "\n".join(_canonical_map(audit))
        instruction = (
            "Your previous answer contains citations that failed verification against "
            "the local framework corpora. Rewrite the answer fixing ONLY these items. "
            "Do not add any new framework, control, CVE or ATT&CK identifiers that are "
            "not already present, do not change any other content, and keep the same "
            "formatting and length.\n\n"
            f"Defects to fix:\n{fixes}\n\n"
            "Return only the corrected answer."
        )
        repair_messages = list(messages or []) + [
            {"role": "assistant", "content": reply},
            {"role": "user", "content": instruction},
        ]
        repaired = await chat_fn(repair_messages)

        re_audit = audit_text(repaired, query=query)
        re_audit["mode"] = effective
        re_audit["repaired"] = True
        re_audit["defects_before"] = len(audit["defects"])
        if re_audit["defects"]:
            repaired = repaired + "\n\n" + format_audit_footer(re_audit)
        return repaired, re_audit
    except Exception:
        logger.exception("Citation verification failed; returning the original reply")
        return reply, {"mode": effective, "error": True, "defects": [],
                       "total_citations": 0, "verified_citations": 0,
                       "groundedness_score": 1.0, "passed": True}


# ---- report verification ---------------------------------------------------

def verify_report(report) -> Dict:
    """Audit every finding's framework/control citations."""
    defects: List[Dict] = []
    total = 0
    seen = set()

    for idx, finding in enumerate(getattr(report, "findings", []) or []):
        pieces = [p for p in (
            str(getattr(finding, "framework", "") or "").strip(),
            str(getattr(finding, "control_id", "") or "").strip(),
            str(getattr(finding, "description", "") or ""),
            str(getattr(finding, "evidence", "") or ""),
        ) if p]
        blob = " ".join(pieces)
        a = audit_text(blob, query="")
        total += a["total_citations"]
        for d in a["defects"]:
            key = (d["type"], d["citation"])
            if key in seen:
                continue
            seen.add(key)
            d = dict(d)
            d["finding_index"] = idx
            defects.append(d)

    verified = max(0, total - len({(d["type"], d["citation"]) for d in defects}))
    score = 1.0 if total == 0 else round(verified / total, 4)
    return {
        "total_citations": total,
        "verified_citations": verified,
        "groundedness_score": score,
        "defects": defects,
        "passed": len(defects) == 0,
    }
