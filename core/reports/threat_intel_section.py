"""Shared shaping for the offline threat-intel section in rendered reports.

Kept in one place so PDF, DOCX and PPTX cannot disagree about what the table
says. Pure functions, no rendering dependencies.
"""
from typing import Dict, List, Tuple

HEADING = "Threat Intelligence & IOC Summary (Offline CISA KEV / MITRE ATT&CK)"
COLUMNS = ["CVE", "KEV Status", "Ransomware", "Due Date", "ATT&CK", "Priority"]


def has_content(summary) -> bool:
    """True only when there is something worth rendering."""
    if summary is None:
        return False
    cves = getattr(summary, "cves", None) or []
    counts = getattr(summary, "ioc_counts", None) or {}
    return bool(cves) or any(counts.values())


def catalog_line(summary) -> str:
    version = getattr(summary, "catalog_version", None) or "unavailable"
    released = getattr(summary, "date_released", None) or "unavailable"
    return f"CISA KEV snapshot {version}, released {released} (offline, air-gap safe)"


def ioc_line(summary) -> str:
    counts = getattr(summary, "ioc_counts", None) or {}
    # (key, singular, plural) so count 1 reads "1 CVE" and "1 hash", not
    # "1 CVEs"/"1 hashs".
    order = [("cves", "CVE", "CVEs"),
             ("ipv4", "IPv4 address", "IPv4 addresses"),
             ("domains", "domain", "domains"),
             ("urls", "URL", "URLs"),
             ("hashes", "hash", "hashes")]
    parts = []
    for key, singular, plural in order:
        n = counts.get(key, 0)
        if not n:
            continue
        parts.append(f"{n} {singular if n == 1 else plural}")
    return "Extracted indicators: " + (", ".join(parts) if parts else "none")


def table_rows(summary) -> List[List[str]]:
    """One row per CVE, already flattened to display strings."""
    rows = [list(COLUMNS)]
    for cve in getattr(summary, "cves", None) or []:
        techniques = cve.get("attack_techniques") or []
        ids = ", ".join(t.get("id", "") for t in techniques) or "-"
        ransomware = cve.get("known_ransomware_use")
        if cve.get("kev_status") == "ACTIVE_IN_KEV":
            ransomware = ransomware or "Unknown"
        else:
            ransomware = "-"
        rows.append([
            cve.get("cve_id", ""),
            cve.get("kev_status", ""),
            str(ransomware),
            cve.get("due_date") or "-",
            ids,
            cve.get("escalation_priority", ""),
        ])
    return rows


def attack_titles(summary) -> List[Tuple[str, str]]:
    """(id, title) pairs, de-duplicated across all CVEs in the summary."""
    seen: Dict[str, str] = {}
    for cve in getattr(summary, "cves", None) or []:
        for t in cve.get("attack_techniques") or []:
            tid, title = t.get("id"), t.get("title", "")
            if tid and tid not in seen:
                seen[tid] = title
    return sorted(seen.items())


def escalation_counts(summary) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for cve in getattr(summary, "cves", None) or []:
        pri = cve.get("escalation_priority", "")
        if pri:
            out[pri] = out.get(pri, 0) + 1
    return out
