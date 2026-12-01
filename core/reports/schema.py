from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
FrameworkName = Literal["NIST_CSF", "OWASP_TOP10", "CIS_CONTROLS"]


class Finding(BaseModel):
    title: str
    severity: SeverityLevel
    description: str
    evidence: str = Field(description="Quoted or paraphrased evidence from the source document")
    source_file: Optional[str] = None
    framework: Optional[FrameworkName] = None
    control_id: Optional[str] = None
    remediation: str


class CitationAuditSummary(BaseModel):
    """Deterministic post-generation citation audit attached to a report."""
    total_citations: int = 0
    verified_citations: int = 0
    groundedness_score: float = 1.0
    passed: bool = True
    defects: List[Dict] = Field(default_factory=list)


class ThreatIntelSummary(BaseModel):
    """Deterministic offline enrichment attached to a report.

    Computed from the engagement's own document chunks, never from the LLM, so a
    report cannot claim KEV status the snapshot does not support.
    """
    catalog_version: Optional[str] = None
    date_released: Optional[str] = None
    ioc_counts: Dict[str, int] = Field(default_factory=dict)
    kev_count: int = 0
    not_in_kev_count: int = 0
    cves: List[Dict] = Field(default_factory=list, description="Per-CVE KEV status and ATT&CK mapping")


class SecurityReport(BaseModel):
    title: str
    client_context: str = Field(description="One-paragraph summary of what was reviewed")
    scope: str
    executive_summary: str
    findings: List[Finding]
    overall_risk_rating: SeverityLevel
    recommendations_summary: List[str]
    diagram: Optional[str] = Field(default=None, description="Optional mermaid flowchart source describing the client architecture or data flow")
    threat_intel_summary: Optional[ThreatIntelSummary] = Field(
        default=None,
        description="Offline CISA KEV / ATT&CK enrichment; None when no IOC was found",
    )
    citation_audit: Optional[CitationAuditSummary] = Field(
        default=None,
        description="Deterministic citation/grounding audit of the findings; None when not run",
    )

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def severity_counts(report: SecurityReport) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in report.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def framework_counts(report: SecurityReport) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in report.findings:
        if finding.framework:
            counts[finding.framework] = counts.get(finding.framework, 0) + 1
    return counts
