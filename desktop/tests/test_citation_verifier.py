"""Offline tests for post-generation citation verification and repair.

Uses the real failure snippets observed in Stage 2 and Enhancement 2, so the
detector is pinned against defects the model actually produced.
"""
import asyncio
import json
import os

import pytest

from core import citation_verifier as cv
from core.reports.schema import SecurityReport, Finding, CitationAuditSummary

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# --------------------------------------------------------------------------- #
# 1. Defect detection on real failure snippets
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('text,query,expected', [
    # Stage 2 T02: CSF 1.1 subcategory numbering cited under CSF 2.0
    ('This violates PR.AC-5 and PR.DS-05.', '', 'withdrawn_id'),
    ('The control DE.AE-01 applies.', '', 'withdrawn_id'),
    # Stage 2 T05/T06: CSF 1.1 ids and a bare function abbreviation
    ('Aligned to PR.AC and PR.DS-06.', '', 'withdrawn_id'),
    ('NIST CSF 2.0 (DR) covers recovery.', '', 'invented_id'),
    # Enhancement 2 P02_v2: invented / mislabelled ATT&CK sub-techniques
    ('The exploit maps to T1190.001.', '', 'invented_id'),
    ('SSH abuse maps to T1021.001.', '', 'invented_id'),
    ('Persistence via T1547.001.', '', 'invented_id'),
    ('Credential access via T1550.003.', '', 'invented_id'),
    # Stage 2 T08/T09: mislabelled framework titles
    ('A05:2025 (Broken Access Control) applies.', '', 'mislabelled_title'),
    ('The issue is A05:2025 Broken Access Control.', '', 'mislabelled_title'),
    # Stage 2 T09: wrong OWASP edition for a 2025 question
    ('A01:2021 Broken Access Control applies.', 'OWASP Top 10:2025', 'wrong_edition'),
    # Enhancement 2: KEV claim for a CVE absent from the snapshot
    ('CVE-2024-3094 is Active in CISA KEV Catalog.', '', 'ungrounded_kev'),
    # fabricated HK clauses
    ('This breaches S17 99.9.', '', 'invented_id'),
    ('See G3 11.4(z).', '', 'invented_id'),
])
def test_detects_real_defect_classes(text, query, expected):
    audit = cv.audit_text(text, query=query)
    types = {d['type'] for d in audit['defects']}
    assert expected in types, f'expected {expected}, got {types} for {text!r}'


def test_defect_records_are_structured():
    audit = cv.audit_text('Mapped to T1021.001.', query='')
    d = audit['defects'][0]
    for field in ('type', 'citation', 'detail', 'suggested_fix'):
        assert d.get(field), f'missing {field}'
    assert 'T1021' in d['suggested_fix']


def test_groundedness_score_arithmetic():
    audit = cv.audit_text('Valid T1190 but invented T1021.001.', query='')
    assert audit['total_citations'] == 2
    assert audit['verified_citations'] == 1
    assert audit['groundedness_score'] == 0.5
    assert audit['passed'] is False


def test_no_citations_scores_one():
    audit = cv.audit_text('Nothing citable here.', query='')
    assert audit['total_citations'] == 0
    assert audit['groundedness_score'] == 1.0
    assert audit['passed'] is True


# --------------------------------------------------------------------------- #
# 2. Zero false positives on clean replies
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('text,query', [
    ('This maps to PR.AA and DE.CM under NIST CSF 2.0.', ''),
    ('A01:2025 Broken Access Control is the top risk.', 'OWASP Top 10:2025'),
    ('S17 11.1.1 requires least privilege.', ''),
    ('G3 11.4(b) mandates a password policy.', ''),
    ('This is T1190 and T1059.', ''),
    ('Falls under TA0001 initial access.', ''),
    ('CVE-2021-44228 is Active in CISA KEV Catalog.', ''),
    ('CWE-89 is SQL injection.', ''),
    ('ISO 27001 A.8.20 covers network security.', ''),
    ('CIS Control 4 requires secure configuration.', ''),
    ('The policy requires annual reviews and strong authentication.', ''),
])
def test_clean_replies_have_no_defects(text, query):
    audit = cv.audit_text(text, query=query)
    assert audit['defects'] == [], f'unexpected defect for {text!r}: {audit["defects"]}'


def test_registry_covers_all_shipped_corpora():
    registry = cv.load_registry()
    assert registry['missing'] == [], f'missing corpora: {registry["missing"]}'
    for key in ('nist_csf', 'owasp_top10', 'cis_controls', 'cwe_top25',
                'mitre_attack', 'hk_dpo_s17', 'hk_dpo_g3'):
        assert registry['ids'][key], f'{key} registry is empty'
    assert registry['kev'], 'KEV id set is empty'


# --------------------------------------------------------------------------- #
# 3. Modes
# --------------------------------------------------------------------------- #

def _run(coro):
    return asyncio.run(coro)


def test_mode_off_returns_reply_untouched():
    called = []

    async def chat_fn(msgs):
        called.append(msgs)
        return 'repaired'

    reply = 'Mapped to T1190.001.'
    out, audit = _run(cv.verify_and_repair_reply(reply, 'q', [], chat_fn, mode='off'))
    assert out == reply
    assert audit['skipped'] is True
    assert called == []


def test_mode_annotate_appends_footer_without_llm_call():
    called = []

    async def chat_fn(msgs):
        called.append(msgs)
        return 'repaired'

    reply = 'Mapped to T1190.001.'
    out, audit = _run(cv.verify_and_repair_reply(reply, 'q', [], chat_fn, mode='annotate'))
    assert called == [], 'annotate mode must not call the LLM'
    assert out.startswith(reply)
    assert 'Citation & Grounding Verification' in out
    assert 'invented_id' in out


def test_mode_annotate_leaves_clean_reply_untouched():
    async def chat_fn(msgs):
        return 'repaired'

    reply = 'This is T1190 and S17 11.1.1.'
    out, audit = _run(cv.verify_and_repair_reply(reply, 'q', [], chat_fn, mode='annotate'))
    assert out == reply, 'a clean reply must be byte-identical'
    assert audit['passed'] is True


def test_mode_repair_calls_llm_once_and_reaudits():
    calls = []

    async def chat_fn(msgs):
        calls.append(list(msgs))
        return 'This maps to T1021 (Remote Services).'

    reply = 'This maps to T1021.001.'
    out, audit = _run(cv.verify_and_repair_reply(reply, 'q', [], chat_fn, mode='repair'))
    assert len(calls) == 1, f'repair must issue exactly one call, got {len(calls)}'
    assert 'T1021.001' not in out
    assert audit['passed'] is True
    assert audit['repaired'] is True
    assert audit['defects_before'] == 1


def test_mode_repair_annotates_residual_defects():
    async def chat_fn(msgs):
        # model fails to fix it
        return 'This still maps to T1021.001.'

    reply = 'This maps to T1021.001.'
    out, audit = _run(cv.verify_and_repair_reply(reply, 'q', [], chat_fn, mode='repair'))
    assert audit['passed'] is False
    assert 'Citation & Grounding Verification' in out, 'residual defects must never be hidden'


def test_verifier_never_raises():
    async def exploding(msgs):
        raise RuntimeError('model down')

    out, audit = _run(cv.verify_and_repair_reply('T1021.001', 'q', [], exploding, mode='repair'))
    assert isinstance(out, str)


def test_footer_empty_when_clean():
    assert cv.format_audit_footer({'defects': []}) == ''
    assert cv.format_audit_footer({}) == ''


# --------------------------------------------------------------------------- #
# 4. Report verification and backward compatibility
# --------------------------------------------------------------------------- #

def test_verify_report_flags_bad_finding_citations():
    report = SecurityReport(
        title='t', client_context='c', scope='s', executive_summary='e',
        findings=[
            Finding(title='good', severity='High', description='Maps to T1190.',
                    evidence='e', remediation='r', framework='NIST_CSF', control_id='PR.AA'),
            Finding(title='bad', severity='High', description='Maps to T1021.001.',
                    evidence='e', remediation='r'),
        ],
        overall_risk_rating='High', recommendations_summary=['r'],
    )
    audit = cv.verify_report(report)
    assert audit['passed'] is False
    assert any(d['citation'] == 'ATT&CK T1021.001' for d in audit['defects'])
    assert audit['total_citations'] >= 2


def test_verify_report_clean_report_passes():
    report = SecurityReport(
        title='t', client_context='c', scope='s', executive_summary='e',
        findings=[Finding(title='a', severity='Low', description='Maps to T1190.',
                          evidence='e', remediation='r',
                          framework='NIST_CSF', control_id='PR.AA')],
        overall_risk_rating='Low', recommendations_summary=['r'],
    )
    audit = cv.verify_report(report)
    assert audit['passed'] is True
    assert audit['groundedness_score'] == 1.0


def test_report_json_without_citation_audit_still_validates():
    data = {
        'title': 't', 'client_context': 'c', 'scope': 's', 'executive_summary': 'e',
        'findings': [{'title': 'f', 'severity': 'High', 'description': 'd',
                      'evidence': 'e', 'remediation': 'r'}],
        'overall_risk_rating': 'High', 'recommendations_summary': ['r'],
    }
    parsed = SecurityReport.model_validate(data)
    assert parsed.citation_audit is None
    assert parsed.threat_intel_summary is None


def test_citation_audit_summary_model_roundtrip():
    audit = cv.verify_report(SecurityReport(
        title='t', client_context='c', scope='s', executive_summary='e',
        findings=[Finding(title='f', severity='High', description='T1021.001',
                          evidence='e', remediation='r')],
        overall_risk_rating='High', recommendations_summary=['r'],
    ))
    summary = CitationAuditSummary(**audit)
    assert summary.passed is False
    assert summary.defects


# --------------------------------------------------------------------------- #
# 5. Config flag
# --------------------------------------------------------------------------- #

def test_verifier_mode_defaults_and_normalisation():
    from core.config import Settings, _normalize_verifier_mode
    assert _normalize_verifier_mode('off') == 'off'
    assert _normalize_verifier_mode('repair') == 'repair'
    assert _normalize_verifier_mode('bogus') == 'annotate'
    assert _normalize_verifier_mode('') == 'annotate'
    assert Settings().citation_verifier_mode in ('off', 'annotate', 'repair')
