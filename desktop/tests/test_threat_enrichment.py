"""Offline threat-intelligence tests: KEV snapshot, IOC extraction, enrichment.

Fully offline and deterministic. No LLM, no network.
"""
import json
import os
import re

import pytest

from core import threat_enrichment as te
from core.reports.schema import SecurityReport, Finding, ThreatIntelSummary

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIXTURE = os.path.join(ROOT, 'evaluation', 'simulated_soc_alert_v2.log')
ATTACK_JSON = os.path.join(ROOT, 'core', 'frameworks', 'mitre_attack.json')


@pytest.fixture(scope='module')
def catalog():
    return te.load_kev_catalog()


@pytest.fixture(scope='module')
def attack_ids():
    with open(ATTACK_JSON, encoding='utf-8') as fh:
        return {e['id'] for e in json.load(fh)}


@pytest.fixture(scope='module')
def fixture_text():
    with open(FIXTURE, encoding='utf-8') as fh:
        return fh.read()


# --------------------------------------------------------------------------- #
# 1. Offline snapshot integrity
# --------------------------------------------------------------------------- #

def test_kev_cache_loads_with_valid_metadata(catalog):
    assert catalog['missing'] is False, 'cisa_kev_cache.json is missing'
    assert catalog['catalogVersion'], 'catalogVersion is empty'
    assert re.fullmatch(r'\d{4}\.\d{2}\.\d{2}', catalog['catalogVersion'])
    assert catalog['dateReleased'], 'dateReleased is empty'
    assert catalog['count'] == len(catalog['vulnerabilities'])
    assert catalog['count'] > 1000, 'snapshot looks truncated'


def test_kev_cache_contains_real_known_kevs(catalog):
    by_cve = catalog['by_cve']
    for cve in ('CVE-2021-44228', 'CVE-2024-3400'):
        assert cve in by_cve, f'{cve} missing from snapshot'
        entry = by_cve[cve]
        for field in ('vendorProject', 'product', 'vulnerabilityName', 'dateAdded',
                      'dueDate', 'knownRansomwareCampaignUse', 'requiredAction'):
            assert entry.get(field), f'{cve} has empty {field}'


def test_kev_cache_is_utf8_and_readable():
    raw = open(te.KEV_PATH, 'rb').read()
    raw.decode('utf-8')


# --------------------------------------------------------------------------- #
# 2. IOC extraction
# --------------------------------------------------------------------------- #

def test_extract_iocs_cves_uppercased_and_deduped():
    iocs = te.extract_iocs('cve-2021-44228 and CVE-2021-44228 and CVE-2024-3400')
    assert iocs['cves'] == ['CVE-2021-44228', 'CVE-2024-3400']


def test_extract_iocs_ipv4_classification():
    text = ('public 185.220.101.42, private 10.1.2.3 and 172.16.5.4, '
            'loopback 127.0.0.1, link-local 169.254.10.20, unspecified 0.0.0.0, '
            'documentation 198.51.100.7')
    ip = te.extract_iocs(text)['ipv4']
    assert ip['public'] == ['185.220.101.42']
    assert set(ip['private']) == {'10.1.2.3', '172.16.5.4'}
    assert ip['loopback'] == ['127.0.0.1']
    assert ip['link_local'] == ['169.254.10.20']
    assert ip['unspecified'] == ['0.0.0.0']
    assert ip['reserved'] == ['198.51.100.7']


def test_extract_iocs_rejects_invalid_octets():
    # 999 is not a valid octet, so this must not be reported as an address
    assert te.extract_iocs('bad 999.1.2.3 here')['ipv4']['public'] == []


def test_extract_iocs_hashes_and_empty_file_flag():
    text = (f'sha256={te.EMPTY_FILE_SHA256} '
            f'md5=2a4d3f8e1c7b9a6f0d5e4c3b2a1908f7 '
            f'sha1=da39a3ee5e6b4b0d3255bfef95601890afd80709')
    h = te.extract_iocs(text)
    assert h['hashes']['sha256'] == [te.EMPTY_FILE_SHA256]
    assert h['hashes']['md5'] == ['2a4d3f8e1c7b9a6f0d5e4c3b2a1908f7']
    assert h['hashes']['sha1'] == ['da39a3ee5e6b4b0d3255bfef95601890afd80709']
    assert any('empty_file_sha256' in n for n in h['notes'])


def test_extract_iocs_no_false_positive_on_filenames():
    """Filenames must never be mistaken for hostnames."""
    names = ['vulnerable-app.py', 'iam-policy.json', 'config.txt', 'app.log',
             'notes.md', 'values.yaml', 'settings.yml', 'nginx.conf', 'app.cfg',
             'lib.dll', 'setup.exe', 'report.pdf', 'doc.docx', 'deck.pptx',
             'data.csv', 'run.sh', 'task.ps1', 'main.js', 'index.html',
             'style.css', 'feed.xml', 'Cargo.toml', 'pyproject.toml']
    for name in names:
        assert te.extract_iocs(name)['domains'] == [], f'false positive on {name}'


def test_extract_iocs_domains_and_urls():
    iocs = te.extract_iocs('visit https://evil.example/a.sh and evil.example twice')
    assert 'https://evil.example/a.sh' in iocs['urls']
    # present only inside the URL -> not duplicated as a bare domain
    assert iocs['domains'] == []

    bare = te.extract_iocs('beacon to update-cdn-sync.example now')
    assert bare['domains'] == ['update-cdn-sync.example']


def test_extract_iocs_on_fixture_is_exact(fixture_text):
    iocs = te.extract_iocs(fixture_text)
    assert set(iocs['cves']) == {'CVE-2021-44228', 'CVE-2024-3400',
                                 'CVE-2023-38408', 'CVE-2024-3094'}
    assert set(iocs['ipv4']['public']) == {'185.220.101.42', '45.155.205.233'}
    assert set(iocs['ipv4']['private']) == {'10.0.31.14', '10.0.31.1'}
    assert set(iocs['ipv4']['reserved']) == {'198.51.100.23', '203.0.113.77'}
    assert len(iocs['urls']) == 2
    assert te.EMPTY_FILE_SHA256 in iocs['hashes']['sha256']


# --------------------------------------------------------------------------- #
# 3. Enrichment: positive and negative control
# --------------------------------------------------------------------------- #

def test_enrich_active_kev_cve():
    [c] = te.enrich_cves(['CVE-2021-44228'])
    assert c['kev_status'] == 'ACTIVE_IN_KEV'
    assert c['escalation_priority'] == 'IMMEDIATE_P1'
    assert c['vendor_project'] == 'Apache'
    assert c['product'] == 'Log4j2'
    assert c['known_ransomware_use'] == 'Known'
    assert c['due_date'] == '2021-12-24'
    assert c['attack_techniques'], 'no ATT&CK technique mapped'


def test_enrich_non_kev_cve_is_negative_control():
    """CVE-2023-38408 is a real published CVE that is absent from the snapshot."""
    [c] = te.enrich_cves(['CVE-2023-38408'])
    assert c['kev_status'] == 'NOT_IN_KEV_SNAPSHOT'
    assert c['escalation_priority'] == 'STANDARD_TRIAGE'
    assert c['attack_techniques'] == []
    # staleness must be transparent
    assert c['catalog_version']
    assert c['date_released']


def test_enrichment_attack_ids_all_exist(attack_ids):
    """No invented sub-techniques: every mapped id must be in the ATT&CK corpus."""
    cves = ['CVE-2021-44228', 'CVE-2024-3400', 'CVE-2023-34362', 'CVE-2021-26855',
            'CVE-2019-0708', 'CVE-2014-6271', 'CVE-2022-22965']
    bad = []
    for c in te.enrich_cves(cves):
        for t in c['attack_techniques']:
            if t['id'] not in attack_ids:
                bad.append(f"{c['cve_id']}: {t['id']}")
            if '.' in t['id']:
                bad.append(f"{c['cve_id']}: sub-technique {t['id']} not in corpus")
    assert not bad, 'invalid ATT&CK ids: ' + '; '.join(bad)


def test_enrichment_never_invents_subtechniques():
    """The Stage 2 probe observed T1190.001; nothing here may produce it."""
    rendered = te.format_context_block(te.enrich_text('CVE-2021-44228 CVE-2024-3400'))
    for invented in ('T1190.001', 'T1190.002'):
        assert invented not in rendered


def test_context_block_states_grounding_rule():
    block = te.format_context_block(te.enrich_text('alert CVE-2021-44228 from 1.2.3.4'))
    assert 'Verified Offline Threat Intelligence' in block
    assert 'ACTIVE_IN_KEV' in block
    assert 'Grounding rule' in block
    assert 'ONLY when marked ACTIVE_IN_KEV' in block


def test_context_block_empty_without_iocs():
    assert te.format_context_block(te.enrich_text('nothing to see here')) == ''


# --------------------------------------------------------------------------- #
# 4. RAG context injection
# --------------------------------------------------------------------------- #

def _stub_retrieval(monkeypatch, user_text, framework_hits=None):
    monkeypatch.setattr('core.vectorstore.query_user_documents', lambda *a, **k: [
        {'id': 'u1', 'text': user_text, 'metadata': {'filename': 'log.txt', 'chunk_index': 0}}])
    monkeypatch.setattr('core.vectorstore.query_frameworks', lambda *a, **k: framework_hits or [])
    from core.rag import build_context_block
    return build_context_block('dummy', 'summarise the log')


def test_context_block_injects_threat_intel(monkeypatch):
    block = _stub_retrieval(monkeypatch,
                            'WAF blocked CVE-2021-44228 from src 185.220.101.42')
    assert 'Verified Offline Threat Intelligence' in block
    assert 'CVE-2021-44228' in block
    assert 'ACTIVE_IN_KEV' in block


def test_context_block_unchanged_without_iocs(monkeypatch):
    """No indicator -> context must be exactly what it was before the feature."""
    block = _stub_retrieval(monkeypatch, 'The policy requires annual reviews.')
    assert 'Verified Offline Threat Intelligence' not in block
    assert '=== Retrieved excerpts from uploaded documents ===' in block


# --------------------------------------------------------------------------- #
# 5. Report schema and rendering
# --------------------------------------------------------------------------- #

def _report(summary):
    return SecurityReport(
        title='T', client_context='c', scope='s', executive_summary='e',
        findings=[Finding(title='f', severity='High', description='d',
                          evidence='ev', remediation='r')],
        overall_risk_rating='High', recommendations_summary=['r'], diagram=None,
        threat_intel_summary=summary,
    )


def _summary():
    return ThreatIntelSummary(
        catalog_version='2026.11.27', date_released='2026-11-27T18:03:12Z',
        ioc_counts={'cves': 2, 'ipv4': 1}, kev_count=2, not_in_kev_count=0,
        cves=te.enrich_cves(['CVE-2021-44228', 'CVE-2024-3400']),
    )


def test_report_defaults_to_none():
    r = _report(None)
    assert r.threat_intel_summary is None
    # pre-existing reports (no key at all) must still validate
    data = r.model_dump(exclude={'threat_intel_summary'})
    assert SecurityReport.model_validate(data).threat_intel_summary is None


def test_report_renders_in_all_formats(tmp_path):
    from core.reports.pdf_report import render_pdf
    from core.reports.docx_report import render_docx
    from core.reports.pptx_report import render_pptx

    for label, summary in (('with', _summary()), ('without', None)):
        rep = _report(summary)
        for ext, fn in (('pdf', render_pdf), ('docx', render_docx), ('pptx', render_pptx)):
            out = str(tmp_path / f'{label}.{ext}')
            fn(rep, out)
            assert os.path.getsize(out) > 1000, f'{ext} render produced nothing'


def test_pdf_contains_threat_intel_section(tmp_path):
    import pymupdf
    from core.reports.pdf_report import render_pdf

    out = str(tmp_path / 'intel.pdf')
    render_pdf(_report(_summary()), out)
    text = '\n'.join(p.get_text() for p in pymupdf.open(out))
    for probe in ('Threat Intelligence & IOC Summary', 'ACTIVE_IN_KEV',
                  'IMMEDIATE_P1', 'CVE-2021-44228', 'Grounding note'):
        assert probe in text, f'missing {probe!r} in PDF'


def test_pdf_has_no_section_when_summary_is_none(tmp_path):
    import pymupdf
    from core.reports.pdf_report import render_pdf

    out = str(tmp_path / 'plain.pdf')
    render_pdf(_report(None), out)
    text = '\n'.join(p.get_text() for p in pymupdf.open(out))
    assert 'Threat Intelligence & IOC Summary' not in text
