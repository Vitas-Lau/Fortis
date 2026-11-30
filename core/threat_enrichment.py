"""Deterministic IOC extraction and offline threat-intel enrichment.

Everything here is pure Python and air-gap safe: the CISA KEV catalog and the
CVE to ATT&CK mapping ship as JSON snapshots in core/frameworks/, so analysis
never touches the network. The only networked path is `--update-kev`, which is
an explicit CLI action.

Why this module exists: the LLM was observed claiming it had "cross-referenced
the live CISA KEV Catalog" when no catalog existed, and inventing the ATT&CK
sub-technique T1190.001. Facts about KEV status and ATT&CK mapping now come
from these functions, not from the model.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

_FW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frameworks")
KEV_PATH = os.path.join(_FW_DIR, "cisa_kev_cache.json")
KEV_MAP_PATH = os.path.join(_FW_DIR, "kev_attack_map.json")
ATTACK_PATH = os.path.join(_FW_DIR, "mitre_attack.json")

KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# ---- patterns -------------------------------------------------------------

RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
RE_URL = re.compile(r"\bhttps?://[^\s<>\"'\)\]]+", re.IGNORECASE)
RE_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
RE_SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_SHA1 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
RE_MD5 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
RE_DOMAIN = re.compile(
    r"(?<![\w@.-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|edu|gov|mil|int|info|biz|dev|app|cloud|hk|uk|cn|tw|jp|de|fr|ru|"
    r"xyz|site|online|local|test|example|internal|lan|corp|company|ai|co|invalid|"
    r"onion|su|ch|au|ca|sg|kr|in|br|nl|se|no|fi|dk|pl|it|es|pt|ie|nz|za|"
    r"edu|ac|or|ne|go)\b)(?![\w-])",
    re.IGNORECASE,
)

# Filenames that look like domains (vulnerable-app.py, iam-policy.json) must not
# be reported as hostnames. The extension check is the reliable guard.
_FILE_EXTENSIONS = {
    "py", "json", "txt", "log", "md", "yaml", "yml", "conf", "cfg", "dll", "exe",
    "pdf", "docx", "pptx", "csv", "sh", "ps1", "js", "html", "css", "xml", "toml",
    "ini", "sql", "bak", "tmp", "doc", "xls", "xlsx", "zip", "gz", "tar", "bat",
    "env", "lock", "map", "ts", "jsx", "tsx", "rb", "go", "java", "c", "cpp", "h",
    "so", "bin", "img", "iso", "db", "sqlite", "pem", "key", "crt", "cer", "p12",
}

# TLDs that are also file extensions. ".example" is a reserved TLD (RFC 2606) and
# is far more likely a host than a file, so it stays a domain.
_AMBIGUOUS_AS_DOMAIN = {"example", "test", "invalid", "local", "internal"}



def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---- catalog loading ------------------------------------------------------

_catalog_cache: Optional[Dict] = None
_catalog_mtime: Optional[float] = None


def load_kev_catalog() -> Dict:
    """Load the offline snapshot. Cached, and reloaded if the file changes."""
    global _catalog_cache, _catalog_mtime
    try:
        mtime = os.path.getmtime(KEV_PATH)
    except OSError:
        return {"catalogVersion": None, "dateReleased": None, "count": 0,
                "vulnerabilities": [], "missing": True}

    if _catalog_cache is not None and _catalog_mtime == mtime:
        return _catalog_cache

    with open(KEV_PATH, encoding="utf-8") as fh:
        data = json.load(fh)
    vulns = data.get("vulnerabilities") or []
    _catalog_cache = {
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "count": data.get("count", len(vulns)),
        "vulnerabilities": vulns,
        "by_cve": {v.get("cveID", "").upper(): v for v in vulns},
        "missing": False,
    }
    _catalog_mtime = mtime
    return _catalog_cache


def _load_attack_titles() -> Dict[str, str]:
    try:
        with open(ATTACK_PATH, encoding="utf-8") as fh:
            entries = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}
    return {e["id"]: e.get("title", "") for e in entries if e.get("id")}


def _load_kev_attack_map() -> Dict:
    try:
        with open(KEV_MAP_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"cve_to_attack": {}, "cwe_to_attack": {}, "default_attack": []}


# ---- IOC extraction -------------------------------------------------------

def _classify_ipv4(ip: str) -> Optional[str]:
    """RFC1918 / loopback / link-local / unspecified / documentation ranges.

    Python's ipaddress module treats the RFC 5737 documentation blocks
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) as neither private nor
    reserved, so an alert log full of TEST-NET addresses would be misfiled as
    public. They are labelled reserved here because they are not routable.
    """
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_unspecified:
        return "unspecified"
    # RFC 5737 documentation ranges: Python 3.13 reports these as is_private,
    # so they must be checked before the private branch or they never surface
    # as their own category.
    if (addr in ipaddress.IPv4Network("192.0.2.0/24")
            or addr in ipaddress.IPv4Network("198.51.100.0/24")
            or addr in ipaddress.IPv4Network("203.0.113.0/24")):
        return "reserved"
    if addr.is_private:
        return "private"
    if addr.is_multicast or addr.is_reserved:
        return "reserved"
    return "public"


def extract_iocs(text: str) -> Dict:
    """Extract deduplicated, normalised indicators. Pure and deterministic."""
    if not text:
        return {"cves": [], "ipv4": {"public": [], "private": [], "loopback": [],
                                     "link_local": [], "unspecified": [], "reserved": []},
                "domains": [], "urls": [], "hashes": {"md5": [], "sha1": [], "sha256": []},
                "notes": []}

    urls = sorted({u.rstrip(".,;:") for u in RE_URL.findall(text)})
    cves = sorted({c.upper() for c in RE_CVE.findall(text)})

    ipv4 = {"public": [], "private": [], "loopback": [], "link_local": [],
            "unspecified": [], "reserved": []}
    seen_ip = set()
    for raw in RE_IPV4.findall(text):
        kind = _classify_ipv4(raw)
        if kind is None or raw in seen_ip:
            continue
        seen_ip.add(raw)
        ipv4[kind].append(raw)
    for k in ipv4:
        ipv4[k].sort()

    # hostnames inside URLs are already represented by urls; skip IPs entirely
    url_hosts = set()
    for u in urls:
        m = re.match(r"https?://([^/:]+)", u, re.IGNORECASE)
        if m:
            url_hosts.add(m.group(1).lower())

    domains = []
    for cand in RE_DOMAIN.findall(text):
        host = cand.lower().rstrip(".")
        tld = host.rsplit(".", 1)[-1]
        if tld in _FILE_EXTENSIONS and tld not in _AMBIGUOUS_AS_DOMAIN:
            continue          # vulnerable-app.py, iam-policy.json, config.txt
        if host in url_hosts:
            continue          # already captured as a URL
        if any(host.endswith("." + h) or host == h for h in url_hosts):
            continue
        domains.append(host)
    domains = sorted(set(domains))

    hashes = {"md5": [], "sha1": [], "sha256": []}
    notes: List[str] = []

    sha256 = sorted({h.lower() for h in RE_SHA256.findall(text)})
    remaining = text
    for h in RE_SHA256.findall(text):
        remaining = remaining.replace(h, " ")

    sha1 = sorted({h.lower() for h in RE_SHA1.findall(remaining)})
    for h in RE_SHA1.findall(remaining):
        remaining = remaining.replace(h, " ")

    md5 = sorted({h.lower() for h in RE_MD5.findall(remaining)})

    hashes["sha256"] = sha256
    hashes["sha1"] = sha1
    hashes["md5"] = md5

    if EMPTY_FILE_SHA256 in sha256:
        notes.append("empty_file_sha256: e3b0c442...b855 is the SHA-256 of an empty "
                      "file, so the referenced payload is likely empty or a placeholder")

    return {"cves": cves, "ipv4": ipv4, "domains": domains, "urls": urls,
            "hashes": hashes, "notes": notes}


def count_iocs(iocs: Dict) -> Dict[str, int]:
    return {
        "cves": len(iocs.get("cves", [])),
        "ipv4": sum(len(v) for v in iocs.get("ipv4", {}).values()),
        "domains": len(iocs.get("domains", [])),
        "urls": len(iocs.get("urls", [])),
        "hashes": sum(len(v) for v in iocs.get("hashes", {}).values()),
    }


def has_iocs(iocs: Dict) -> bool:
    counts = count_iocs(iocs)
    return any(counts.values())


# ---- CVE enrichment -------------------------------------------------------

def _attack_entries(ids: Iterable[str], titles: Dict[str, str]) -> List[Dict]:
    out = []
    for tid in ids:
        if tid in titles:
            out.append({"id": tid, "title": titles[tid]})
    return out


def enrich_cves(cves: List[str]) -> List[Dict]:
    """Classify each CVE against the offline snapshot, deterministically."""
    catalog = load_kev_catalog()
    by_cve = catalog.get("by_cve", {})
    titles = _load_attack_titles()
    mapping = _load_kev_attack_map()

    cve_to_attack = mapping.get("cve_to_attack", {})
    cwe_to_attack = mapping.get("cwe_to_attack", {})
    default_attack = mapping.get("default_attack", [])

    results = []
    for cve in cves:
        key = (cve or "").strip().upper()
        entry = by_cve.get(key)
        if entry:
            attack_ids = list(cve_to_attack.get(key, []))
            if not attack_ids:
                for cwe in entry.get("cwes") or []:
                    if cwe in cwe_to_attack:
                        attack_ids.extend(cwe_to_attack[cwe])
            if not attack_ids:
                attack_ids = list(default_attack)

            # dedupe while preserving order
            seen, ordered = set(), []
            for tid in attack_ids:
                if tid not in seen:
                    seen.add(tid)
                    ordered.append(tid)

            results.append({
                "cve_id": key,
                "kev_status": "ACTIVE_IN_KEV",
                "vendor_project": entry.get("vendorProject"),
                "product": entry.get("product"),
                "vulnerability_name": entry.get("vulnerabilityName"),
                "date_added": entry.get("dateAdded"),
                "due_date": entry.get("dueDate"),
                "known_ransomware_use": entry.get("knownRansomwareCampaignUse"),
                "required_action": entry.get("requiredAction"),
                "short_description": entry.get("shortDescription"),
                "cwes": entry.get("cwes") or [],
                "escalation_priority": "IMMEDIATE_P1",
                "attack_techniques": _attack_entries(ordered, titles),
                "catalog_version": catalog.get("catalogVersion"),
                "date_released": catalog.get("dateReleased"),
            })
        else:
            results.append({
                "cve_id": key,
                "kev_status": "NOT_IN_KEV_SNAPSHOT",
                "vendor_project": None,
                "product": None,
                "vulnerability_name": None,
                "date_added": None,
                "due_date": None,
                "known_ransomware_use": None,
                "required_action": None,
                "short_description": None,
                "cwes": [],
                "escalation_priority": "STANDARD_TRIAGE",
                "attack_techniques": [],
                "catalog_version": catalog.get("catalogVersion"),
                "date_released": catalog.get("dateReleased"),
            })
    return results


def enrich_text(text: str) -> Dict:
    """One-call convenience: IOCs plus KEV classification for any CVEs found."""
    iocs = extract_iocs(text)
    enriched = enrich_cves(iocs["cves"])
    catalog = load_kev_catalog()
    return {
        "iocs": iocs,
        "counts": count_iocs(iocs),
        "cves": enriched,
        "kev_hits": sum(1 for c in enriched if c["kev_status"] == "ACTIVE_IN_KEV"),
        "catalog_version": catalog.get("catalogVersion"),
        "date_released": catalog.get("dateReleased"),
        "catalog_count": catalog.get("count", 0),
        "generated_at": _now_iso(),
    }


# ---- prompt context -------------------------------------------------------

GROUNDING_RULE = (
    "Report a CVE as Active in CISA KEV ONLY when marked ACTIVE_IN_KEV above; "
    "for NOT_IN_KEV_SNAPSHOT, explicitly state it is not present in the offline snapshot."
)


def format_context_block(enrichment: Dict) -> str:
    """Render the verified block the model must ground its KEV claims in."""
    if not enrichment:
        return ""
    iocs = enrichment.get("iocs") or {}
    counts = enrichment.get("counts") or count_iocs(iocs)
    cves = enrichment.get("cves") or []
    if not any(counts.values()) and not cves:
        return ""

    version = enrichment.get("catalog_version") or "unavailable"
    released = enrichment.get("date_released") or "unavailable"
    lines = [f"=== Verified Offline Threat Intelligence (CISA KEV Snapshot {version}, "
             f"released {released}) ==="]

    lines.append("Extracted indicators (deterministic, not model-generated):")
    lines.append(f"- CVEs: {counts.get('cves', 0)}"
                 + (f" -> {', '.join(iocs.get('cves', []))}" if iocs.get("cves") else ""))
    ipv4 = iocs.get("ipv4") or {}
    for kind in ("public", "private", "loopback", "link_local", "unspecified", "reserved"):
        if ipv4.get(kind):
            lines.append(f"- IPv4 ({kind}): {', '.join(ipv4[kind])}")
    if iocs.get("domains"):
        lines.append(f"- Domains: {', '.join(iocs['domains'])}")
    if iocs.get("urls"):
        lines.append(f"- URLs: {', '.join(iocs['urls'])}")
    hashes = iocs.get("hashes") or {}
    for hkind in ("sha256", "sha1", "md5"):
        if hashes.get(hkind):
            lines.append(f"- {hkind.upper()}: {', '.join(hashes[hkind])}")
    for note in iocs.get("notes") or []:
        lines.append(f"- NOTE: {note}")

    if cves:
        lines.append("")
        lines.append("CVE status against the offline CISA KEV snapshot:")
        for c in cves:
            if c["kev_status"] == "ACTIVE_IN_KEV":
                techniques = ", ".join(
                    f"{t['id']} ({t['title']})" for t in c.get("attack_techniques") or []
                ) or "none mapped"
                lines.append(
                    f"- {c['cve_id']}: ACTIVE_IN_KEV | {c.get('vendor_project')} "
                    f"{c.get('product')} | {c.get('vulnerability_name')} | "
                    f"added {c.get('date_added')} | due {c.get('due_date')} | "
                    f"ransomware={c.get('known_ransomware_use')} | "
                    f"priority={c.get('escalation_priority')} | ATT&CK: {techniques}"
                )
            else:
                lines.append(
                    f"- {c['cve_id']}: NOT_IN_KEV_SNAPSHOT (absent from catalog "
                    f"{version}) | priority={c.get('escalation_priority')}"
                )
    else:
        lines.append("")
        lines.append("No CVE identifiers present, so no KEV classification applies.")

    lines.append("")
    lines.append("Grounding rule: " + GROUNDING_RULE)
    return "\n".join(lines)


# ---- snapshot refresh (explicit CLI only) ---------------------------------

def update_kev_snapshot(timeout: int = 180) -> Dict:
    """Download the official feed and replace the offline snapshot."""
    req = urllib.request.Request(KEV_FEED_URL, headers={"User-Agent": "Fortis-CW2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()

    data = json.loads(raw)
    for key in ("catalogVersion", "dateReleased", "count", "vulnerabilities"):
        if key not in data:
            raise ValueError(f"KEV feed missing expected key: {key}")
    if len(data["vulnerabilities"]) != data["count"]:
        raise ValueError("KEV feed count does not match vulnerabilities length")

    os.makedirs(_FW_DIR, exist_ok=True)
    with open(KEV_PATH, "wb") as fh:
        fh.write(raw)

    global _catalog_cache, _catalog_mtime
    _catalog_cache = None
    _catalog_mtime = None
    return {"catalogVersion": data["catalogVersion"], "dateReleased": data["dateReleased"],
            "count": data["count"], "bytes": len(raw)}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Fortis offline threat-intel helpers")
    ap.add_argument("--update-kev", action="store_true",
                    help="refresh core/frameworks/cisa_kev_cache.json from CISA")
    ap.add_argument("--status", action="store_true", help="show snapshot metadata")
    ap.add_argument("--iocs", metavar="PATH", help="print extracted IOCs for a file")
    args = ap.parse_args(argv)

    if args.update_kev:
        info = update_kev_snapshot()
        print(f"KEV snapshot refreshed: {info['catalogVersion']} "
              f"({info['count']} vulnerabilities, {info['bytes']} bytes)")
        return 0

    if args.status or not any((args.update_kev, args.iocs)):
        cat = load_kev_catalog()
        print(f"snapshot : {KEV_PATH}")
        print(f"version  : {cat.get('catalogVersion')}")
        print(f"released : {cat.get('dateReleased')}")
        print(f"count    : {cat.get('count')}")
        print(f"missing  : {cat.get('missing', False)}")
        return 0

    if args.iocs:
        with open(args.iocs, encoding="utf-8") as fh:
            text = fh.read()
        print(json.dumps(enrich_text(text), indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
