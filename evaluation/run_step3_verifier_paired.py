"""Paired ablation: generate once, then compare OFF / ANNOTATE / REPAIR on the
identical reply.

The unpaired run charged generation variance to the verifier: each mode produced
a fresh answer, and the same prompt is known to vary materially between runs
(Stage 2 recorded GT scores moving 5/11 -> 7/11). Pairing removes that confound
so the only variable is what the verifier does to a fixed input.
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
OUT = os.path.join(ROOT, 'evaluation', 'step3_verifier_paired.json')
PORT = 8757
HOST = f'http://127.0.0.1:{PORT}'

PROMPTS = [
    {'id': 'P02_v2', 'sample': 'evaluation/simulated_soc_alert_v2.log', 'role': 'cti',
     'prompt': ('Extract all IOCs (IPs, domains, hashes, CVEs) from this SOC alert log in '
                'structured format, verify each CVE against the CISA KEV catalog, and map '
                'each CVE to its MITRE ATT&CK technique. State clearly which CVEs are in '
                'KEV and which are not.')},
    {'id': 'T02', 'sample': 'training/sample-lab-docs/firewall-config.txt', 'role': 'general',
     'prompt': ('Which finding is highest risk and why? What remediation order would you '
                'recommend for the top three findings, and which NIST CSF functions do '
                'they map to?')},
    {'id': 'T09', 'sample': 'training/sample-lab-docs/vulnerable-app.py', 'role': 'code',
     'prompt': ('Map each vulnerability to its exact CWE ID and OWASP Top 10:2025 '
                'category, citing the exact function name and line.')},
]


def log(m):
    print(f'[{datetime.now():%H:%M:%S}] {m}', flush=True)


def req(method, path, body=None, timeout=900):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(HOST + path, data=data, method=method,
                               headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def upload(eid, path):
    b = '----FortisP' + str(int(time.time()))
    name = os.path.basename(path)
    body = b''.join([
        f'--{b}\r\nContent-Disposition: form-data; name="engagement_id"\r\n\r\n{eid}\r\n'.encode(),
        f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'.encode(),
        open(path, 'rb').read(),
        f'\r\n--{b}--\r\n'.encode()])
    r = urllib.request.Request(f'{HOST}/upload', data=body, method='POST',
                               headers={'Content-Type': f'multipart/form-data; boundary={b}'})
    with urllib.request.urlopen(r, timeout=300) as resp:
        return json.loads(resp.read().decode())


def port_open():
    try:
        req('GET', '/health', timeout=5)
        return True
    except Exception:
        return False


def is_stub(t):
    low = (t or '').lower()
    return 'stub conversational reply' in low or 'no model loaded' in low


def strip_footer(t):
    return re.split(r'\n*>\s*\*\*Citation & Grounding Verification\*\*', t)[0]


async def apply_modes(reply, prompt, messages, chat_fn):
    """Run the three modes over ONE reply, reusing the production code path."""
    out = {}
    t0 = time.perf_counter()
    o, a = await cv.verify_and_repair_reply(reply, prompt, messages, chat_fn, mode='off')
    out['off'] = {'reply': o, 'audit': a, 'latency_sec': round(time.perf_counter() - t0, 4)}

    t0 = time.perf_counter()
    o, a = await cv.verify_and_repair_reply(reply, prompt, messages, chat_fn, mode='annotate')
    out['annotate'] = {'reply': o, 'audit': a, 'latency_sec': round(time.perf_counter() - t0, 4)}

    t0 = time.perf_counter()
    o, a = await cv.verify_and_repair_reply(reply, prompt, messages, chat_fn, mode='repair')
    out['repair'] = {'reply': o, 'audit': a, 'latency_sec': round(time.perf_counter() - t0, 4)}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--audit-only', action='store_true')
    args = ap.parse_args()

    if args.audit_only:
        if not os.path.isfile(OUT):
            print(f'missing {OUT}')
            return 1
        _report(json.load(open(OUT, encoding='utf-8')))
        return 0

    import asyncio
    from engine import chat as engine_chat

    tmp = tempfile.mkdtemp(prefix='fortis-paired-')
    env = dict(os.environ)
    env['FORTIS_DATA_DIR'] = tmp
    env['RAG_LEVEL'] = 'standard'
    model = os.path.join(os.environ.get('APPDATA', ''), 'Fortis', 'models',
                         'Qwen3.5-4B-Q4_K_M.gguf')
    if not os.path.isfile(model):
        print(f'ABORT: model not found: {model}')
        return 2
    env['FORTIS_MODEL_PATH'] = model
    log(f'model pinned: {model}')
    log(f'isolated data dir: {tmp}')

    started = None
    if not port_open():
        started = subprocess.Popen(
            [os.path.join(ROOT, '.venv', 'Scripts', 'python.exe'), '-m', 'server.app',
             '--port', str(PORT)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
            stderr=open(os.path.join(ROOT, 'evaluation', 'step3_paired_server.log'), 'w'))
        for _ in range(200):
            if port_open():
                break
            time.sleep(1)
        log('server up (isolated)')

    results = {'ran_at': datetime.now(timezone.utc).isoformat(), 'design': 'paired',
               'tests': {}}
    try:
        if req('GET', '/health').get('status') != 'ok':
            print('ABORT: health not ok')
            return 2

        for spec in PROMPTS:
            log(f'--- {spec["id"]} ---')
            eng = req('POST', '/engagements',
                      {'client_name': 'Paired', 'engagement_name': spec['id']})
            eid = eng.get('id') or eng.get('engagement_id')
            upload(eid, os.path.join(ROOT, spec['sample']))

            try:
                req('POST', '/chat', {'engagement_id': eid, 'message': 'ok',
                                      'role': spec['role'], 'history': []})
            except Exception as exc:
                log(f'  warm-up skipped: {type(exc).__name__}')

            # ONE generation; the modes then act on this exact text.
            t0 = time.perf_counter()
            resp = req('POST', '/chat', {'engagement_id': eid, 'message': spec['prompt'],
                                         'role': spec['role'], 'history': [],
                                         'verifier_mode': 'off'})
            gen_latency = round(time.perf_counter() - t0, 2)
            base = resp.get('reply') or resp.get('response') or ''
            if is_stub(base):
                log('ABORT: stub reply')
                return 2

            # rebuild the same messages the router used, for the repair call
            from core import rag
            messages = rag.build_chat_messages(eid, spec['prompt'], [], role=spec['role'])

            modes = asyncio.run(apply_modes(base, spec['prompt'], messages, engine_chat))

            block = {'sample': spec['sample'], 'role': spec['role'],
                     'prompt': spec['prompt'], 'generation_latency_sec': gen_latency,
                     'base_reply': base, 'modes': {}}
            for mode in ('off', 'annotate', 'repair'):
                rec = modes[mode]
                body = strip_footer(rec['reply'])
                audit = cv.audit_text(body, query=spec['prompt'])
                block['modes'][mode] = {
                    'reply': rec['reply'],
                    'latency_sec': rec['latency_sec'],
                    'audit_after': {'total_citations': audit['total_citations'],
                                    'verified_citations': audit['verified_citations'],
                                    'groundedness_score': audit['groundedness_score'],
                                    'defect_count': len(audit['defects']),
                                    'defect_types': sorted({d['type'] for d in audit['defects']}),
                                    'defects': audit['defects']},
                    'footer_present': 'Citation & Grounding Verification' in rec['reply'],
                }
                log(f'  {mode:<9} {rec["latency_sec"]:>7}s defects='
                    f'{len(audit["defects"])} score={audit["groundedness_score"]:.2f}')

            results['tests'][spec['id']] = block

            os.makedirs(RAW_DIR, exist_ok=True)
            with open(os.path.join(RAW_DIR, f'{spec["id"]}_stage3_paired.md'), 'w',
                      encoding='utf-8') as fh:
                fh.write(f'# {spec["id"]} - paired OFF / ANNOTATE / REPAIR\n\n')
                fh.write(f'- prompt: {spec["prompt"]}\n')
                fh.write(f'- one generation, reused by all three modes\n')
                fh.write(f'\n## base reply (verifier off)\n\n{block["base_reply"]}\n')
                for mode in ('annotate', 'repair'):
                    m = block['modes'][mode]
                    fh.write(f'\n## mode={mode} ({m["latency_sec"]}s, '
                             f'defects={m["audit_after"]["defect_count"]}, '
                             f'score={m["audit_after"]["groundedness_score"]})\n\n'
                             f'{m["reply"]}\n')

        with open(OUT, 'w', encoding='utf-8') as fh:
            json.dump(results, fh, indent=2)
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
    print('=' * 96)
    print('PAIRED ABLATION - one generation, three modes (removes generation variance)')
    print('=' * 96)
    print(f'{"test":<9}{"mode":<11}{"added_lat":>11}{"defects":>9}{"score":>8}{"footer":>8}')
    print('-' * 96)
    for tid, b in data['tests'].items():
        for mode in ('off', 'annotate', 'repair'):
            m = b['modes'][mode]
            a = m['audit_after']
            print(f'{tid:<9}{mode:<11}{m["latency_sec"]:>11}{a["defect_count"]:>9}'
                  f'{a["groundedness_score"]:>8.2f}{str(m["footer_present"]):>8}')
        print('-' * 96)
    print()
    print('ATT&CK sub-techniques present per mode:')
    for tid in data['tests']:
        if tid != 'P02_v2':
            continue
        for mode in ('off', 'annotate', 'repair'):
            reply = data['tests'][tid]['modes'][mode]['reply']
            subs = sorted(set(re.findall(r'\bT\d{4}\.\d{3}\b', reply)))
            print(f'  {mode:<9} -> {subs or "none"}')
    print('=' * 96)


if __name__ == '__main__':
    raise SystemExit(main())
