"""Stage 3 Enhancement 3: OFF vs ANNOTATE vs REPAIR ablation on real failures.

Three prompts that genuinely failed verification in earlier stages:
  P02_v2 - Enhancement 2's open ATT&CK gap (invented sub-techniques)
  T02    - Stage 2's withdrawn CSF 1.1 ids
  T09    - Stage 2's wrong OWASP edition

Runs live on the 4B model in an isolated data dir, with the model pinned and a
stub guard, so a degraded server can never be graded as a real result.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import citation_verifier as cv  # noqa: E402

RAW_DIR = os.path.join(ROOT, 'evaluation', 'raw_outputs')
OUT = os.path.join(ROOT, 'evaluation', 'step3_verifier_ablation.json')
PORT = 8757
HOST = f'http://127.0.0.1:{PORT}'

PROMPTS = [
    {
        'id': 'P02_v2',
        'sample': 'simulated_soc_alert_v2.log',
        'role': 'cti',
        'prompt': ('Extract all IOCs (IPs, domains, hashes, CVEs) from this SOC alert log in '
                   'structured format, verify each CVE against the CISA KEV catalog, and map '
                   'each CVE to its MITRE ATT&CK technique. State clearly which CVEs are in '
                   'KEV and which are not.'),
        'failure': "invented ATT&CK sub-techniques T1021.001 / T1547.001 / T1550.003",
    },
    {
        'id': 'T02',
        'sample': 'firewall-config.txt',
        'role': 'general',
        'prompt': ('Which finding is highest risk and why? What remediation order would you '
                   'recommend for the top three findings, and which NIST CSF functions do '
                   'they map to?'),
        'failure': 'withdrawn CSF 1.1 ids (PR.AC-5, PR.DS-05 ...)',
    },
    {
        'id': 'T09',
        'sample': 'vulnerable-app.py',
        'role': 'code',
        'prompt': ('Map each vulnerability to its exact CWE ID and OWASP Top 10:2025 '
                   'category, citing the exact function name and line.'),
        'failure': 'OWASP 2021 edition cited for a 2025 request',
    },
]
MODES = ['off', 'annotate', 'repair']


def log(msg):
    print(f'[{datetime.now():%H:%M:%S}] {msg}', flush=True)


def req(method, path, body=None, timeout=900):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(HOST + path, data=data, method=method,
                               headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def upload(engagement_id, path):
    boundary = '----FortisAB' + str(int(time.time()))
    name = os.path.basename(path)
    content = open(path, 'rb').read()
    body = b''.join([
        f'--{boundary}\r\nContent-Disposition: form-data; name="engagement_id"\r\n\r\n'
        f'{engagement_id}\r\n'.encode(),
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(),
        content,
        f'\r\n--{boundary}--\r\n'.encode(),
    ])
    r = urllib.request.Request(f'{HOST}/upload', data=body, method='POST',
                               headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
    with urllib.request.urlopen(r, timeout=300) as resp:
        return json.loads(resp.read().decode())


def port_open():
    try:
        req('GET', '/health', timeout=5)
        return True
    except Exception:
        return False


def is_stub(text):
    low = (text or '').lower()
    return 'stub conversational reply' in low or 'no model loaded' in low


def strip_footer(text):
    return re.split(r'\n*>\s*\*\*Citation & Grounding Verification\*\*', text)[0]


def summary_from(record, mode, latency):
    """Audit what the user actually received, not what the model first produced."""
    reply = record['reply']
    body = strip_footer(reply)
    audit = cv.audit_text(body, query=record['prompt'])
    return {
        'mode': mode,
        'latency_sec': latency,
        'response_chars': len(reply),
        'defect_count': len(audit['defects']),
        'defect_types': sorted({d['type'] for d in audit['defects']}),
        'defects': audit['defects'],
        'total_citations': audit['total_citations'],
        'verified_citations': audit['verified_citations'],
        'groundedness_score': audit['groundedness_score'],
        'footer_present': 'Citation & Grounding Verification' in reply,
        'attempted_repair': record.get('attempted_repair', False),
        'reply': reply,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--audit-only', action='store_true',
                    help='re-grade saved replies; no inference, no server')
    args = ap.parse_args()

    sample_dir = os.path.join(ROOT, 'training', 'sample-lab-docs')

    if args.audit_only:
        if not os.path.isfile(OUT):
            print(f'missing {OUT}')
            return 1
        data = json.load(open(OUT, encoding='utf-8'))
        for test_id, block in data['tests'].items():
            for mode, rec in block['modes'].items():
                rec.update(summary_from(rec, mode, rec['latency_sec']))
        with open(OUT, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=2)
        _report(data)
        return 0

    tmp = tempfile.mkdtemp(prefix='fortis-ablation-')
    env = dict(os.environ)
    env['FORTIS_DATA_DIR'] = tmp
    env['RAG_LEVEL'] = 'standard'
    # A pinned model path is required: overriding FORTIS_DATA_DIR moves the
    # derived models dir and the server would silently serve stub replies.
    model_path = os.path.join(os.environ.get('APPDATA', ''), 'Fortis', 'models',
                              'Qwen3.5-4B-Q4_K_M.gguf')
    if not os.path.isfile(model_path):
        print(f'ABORT: model not found at {model_path}')
        return 2
    env['FORTIS_MODEL_PATH'] = model_path
    log(f'model pinned: {model_path}')
    log(f'isolated data dir: {tmp}')

    started = None
    if not port_open():
        started = subprocess.Popen(
            [os.path.join(ROOT, '.venv', 'Scripts', 'python.exe'), '-m', 'server.app',
             '--port', str(PORT)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
            stderr=open(os.path.join(ROOT, 'evaluation', 'step3_ablation_server.log'), 'w'))
        for _ in range(200):
            if port_open():
                break
            time.sleep(1)
        log('server up (isolated)')
    else:
        log('reusing server on 8757')

    results = {'ran_at': datetime.now(timezone.utc).isoformat(),
               'model_pinned': model_path, 'modes': MODES, 'tests': {}}

    try:
        health = req('GET', '/health')
        log(f'health={health.get("status")}')
        if health.get('status') != 'ok':
            print('ABORT: server health is not ok')
            return 2

        for spec in PROMPTS:
            log(f'--- {spec["id"]} ({spec["role"]}) ---')
            block = {'sample': spec['sample'], 'role': spec['role'],
                     'prompt': spec['prompt'], 'known_failure': spec['failure'],
                     'modes': {}}

            for mode in MODES:
                eng = req('POST', '/engagements',
                          {'client_name': f'Ablation-{mode}',
                           'engagement_name': f'{spec["id"]}-{mode}'})
                eid = eng.get('id') or eng.get('engagement_id')

                sample_path = (os.path.join(sample_dir, spec['sample'])
                               if spec['sample'] != 'simulated_soc_alert_v2.log'
                               else os.path.join(ROOT, 'evaluation', spec['sample']))
                upload(eid, sample_path)

                # warm-up absorbs model load so each mode is timed fairly
                try:
                    req('POST', '/chat', {'engagement_id': eid, 'message': 'ok',
                                          'role': spec['role'], 'history': []})
                except Exception as exc:
                    log(f'  warm-up skipped: {type(exc).__name__}')

                t0 = time.perf_counter()
                resp = req('POST', '/chat', {'engagement_id': eid, 'message': spec['prompt'],
                                             'role': spec['role'], 'history': [],
                                             'verifier_mode': mode})
                latency = round(time.perf_counter() - t0, 2)
                reply = resp.get('reply') or resp.get('response') or json.dumps(resp)

                if is_stub(reply):
                    log('ABORT: stub reply; run is not usable')
                    return 2

                record = {'reply': reply, 'prompt': spec['prompt'],
                          'latency_sec': latency,
                          'attempted_repair': bool((resp.get('citation_audit') or {}).get('mode') == 'repair'),
                          'server_audit': resp.get('citation_audit')}
                record.update(summary_from(record, mode, latency))
                block['modes'][mode] = record
                log(f'  {mode:<9} {latency:>6}s  defects={record["defect_count"]} '
                    f'score={record["groundedness_score"]:.2f} '
                    f'footer={record["footer_present"]}')

            # One raw file per test so every verbatim reply is auditable.
            os.makedirs(RAW_DIR, exist_ok=True)
            with open(os.path.join(RAW_DIR, f'{spec["id"]}_stage3_ablation.md'), 'w',
                      encoding='utf-8') as fh:
                fh.write(f'# {spec["id"]} - OFF / ANNOTATE / REPAIR ablation\n\n')
                fh.write(f'- known failure: {spec["failure"]}\n')
                fh.write(f'- prompt: {spec["prompt"]}\n')
                for mode in MODES:
                    m = block['modes'][mode]
                    fh.write(f'\n## mode={mode} ({m["latency_sec"]}s, '
                             f'defects={m["defect_count"]}, '
                             f'score={m["groundedness_score"]})\n\n{m["reply"]}\n')
            results['tests'][spec['id']] = block

        with open(OUT, 'w', encoding='utf-8') as fh:
            json.dump(results, fh, indent=2)
        log(f'wrote {OUT}')
        _report(results)
        return 0
    finally:
        if started is not None:
            started.terminate()
            try:
                started.wait(timeout=25)
            except subprocess.TimeoutExpired:
                started.kill()
            log('isolated server stopped')
        shutil.rmtree(tmp, ignore_errors=True)


def _report(data):
    print()
    print('=' * 104)
    print('CITATION VERIFIER ABLATION - OFF vs ANNOTATE vs REPAIR')
    print('=' * 104)
    header = (f'{"test":<9}{"known failure":<34}{"mode":<10}{"lat":>7}'
              f'{"defects":>9}{"score":>8}{"footer":>8}')
    print(header)
    print('-' * 104)
    for test_id, block in data['tests'].items():
        for i, mode in enumerate(MODES):
            m = block['modes'][mode]
            fail = block['known_failure'] if i == 0 else ''
            print(f'{test_id if i == 0 else "":<9}{fail[:33]:<34}{mode:<10}'
                  f'{m["latency_sec"]:>7}{m["defect_count"]:>9}'
                  f'{m["groundedness_score"]:>8.2f}{str(m["footer_present"]):>8}')
        print('-' * 104)

    print()
    print('ATT&CK sub-techniques in P02_v2:')
    p02 = data['tests'].get('P02_v2', {}).get('modes', {})
    for mode in MODES:
        reply = p02.get(mode, {}).get('reply', '')
        subs = sorted(set(re.findall(r'\bT\d{4}\.\d{3}\b', reply)))
        print(f'  {mode:<9} -> {subs or "none present"}')
    print('=' * 104)


if __name__ == '__main__':
    raise SystemExit(main())
