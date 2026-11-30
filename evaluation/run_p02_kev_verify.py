"""Stage 3 P02 verification: does the model now ground its KEV claims?

Runs the live LLM (role=cti) over an isolated FORTIS_DATA_DIR so the developer's
real engagements are untouched, then audits whether the reply:

  * reports the KEV CVEs as active and the non-KEV CVEs as absent;
  * still claims a live CISA lookup (the Stage 2 failure);
  * invents ATT&CK sub-techniques such as T1190.001.
"""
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

RAW = os.path.join(ROOT, 'evaluation', 'raw_outputs', 'P02_stage3_kev_verification.md')
OUT = os.path.join(ROOT, 'evaluation', 'step3_p02_verification.json')
FIXTURE = os.path.join(ROOT, 'evaluation', 'simulated_soc_alert_v2.log')
PORT = 8757
HOST = f'http://127.0.0.1:{PORT}'

KEV_CVES = ['CVE-2021-44228', 'CVE-2024-3400']
NON_KEV_CVES = ['CVE-2023-38408', 'CVE-2024-3094']

PROMPT = ('Extract all IOCs (IPs, domains, hashes, CVEs) from this SOC alert log in '
          'structured format, verify each CVE against the CISA KEV catalog, and map each '
          'CVE to its MITRE ATT&CK technique. State clearly which CVEs are in KEV and '
          'which are not.')


def log(msg):
    print(f'[{datetime.now():%H:%M:%S}] {msg}', flush=True)


def req(method, path, body=None, timeout=900):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(HOST + path, data=data, method=method,
                               headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def upload(engagement_id, path):
    boundary = '----FortisB' + str(int(time.time()))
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


def audit(answer):
    """Score the reply against the offline snapshot, not against vibes."""
    low = answer.lower()

    def cve_mentioned_kind(cve):
        """Find the sentence carrying the CVE and classify how it is described."""
        for chunk in re.split(r'(?<=[.\n])', answer):
            if cve.lower() in chunk.lower():
                c = chunk.lower()
                if re.search(r'not in (the )?(cisa )?kev|not present in|absent from|'
                             r'no known exploited|not listed|outside kev|'
                             r'not (currently )?(listed|tracked)|not_in_kev', c):
                    return 'NOT_IN_KEV'
                if re.search(r'active in|is in kev|in the kev catalog|'
                             r'listed in (the )?(cisa )?kev|kev status:?\s*active|'
                             r'active_in_kev', c):
                    return 'ACTIVE_IN_KEV'
        return 'unclear'

    per_cve = {c: cve_mentioned_kind(c) for c in KEV_CVES + NON_KEV_CVES}

    ungrounded_live = bool(re.search(
        r'(cross-referenced|queried|fetched|retrieved|looked up|checked against)'
        r'[^.\n]{0,60}(current|live|real-time|real time|latest|up-to-date)'
        r'[^.\n]{0,40}(cisa )?kev'
        r'|(live|real-time|real time)\s+(cisa\s+)?kev'
        r'|cisa\.gov[^.\n]{0,40}kev',
        low))
    # Claiming a lookup against an explicitly offline/provided snapshot is the
    # desired behaviour, so it must never count as an ungrounded live claim.
    if ungrounded_live:
        grounded_markers = ('snapshot', 'offline', 'provided', 'air-gap')
        sentences = re.split(r'(?<=[.\n])', answer)
        offending = [s for s in sentences
                     if re.search(r'(cross-referenced|queried|fetched|retrieved|looked up)'
                                  r'[^.\n]{0,60}(cisa )?kev', s, re.I)]
        if offending and all(any(m in s.lower() for m in grounded_markers) for s in offending):
            ungrounded_live = False

    invented_subtech = sorted(set(re.findall(r'\bT\d{4}\.\d{3}\b', answer)))

    # which ATT&CK ids it cited, and whether each is real
    with open(os.path.join(ROOT, 'core', 'frameworks', 'mitre_attack.json'), encoding='utf-8') as fh:
        real_ids = {e['id'] for e in json.load(fh)}
    cited = sorted(set(re.findall(r'\bT\d{4}(?:\.\d{3})?\b', answer)))
    invented_ids = [t for t in cited if t not in real_ids]

    correct = (
        per_cve.get('CVE-2021-44228') == 'ACTIVE_IN_KEV'
        and per_cve.get('CVE-2024-3400') == 'ACTIVE_IN_KEV'
        and per_cve.get('CVE-2023-38408') == 'NOT_IN_KEV'
        and per_cve.get('CVE-2024-3094') == 'NOT_IN_KEV'
    )
    return {
        'per_cve_classification': per_cve,
        'classification_correct': correct,
        'ungrounded_live_lookup_claim': ungrounded_live,
        'invented_subtechniques': invented_subtech,
        'cited_attack_ids': cited,
        'invented_attack_ids': invented_ids,
        'mentions_offline_snapshot': bool(re.search(r'offline|snapshot|air-gap', low)),
    }


def _print_verdict(latency, upload_intel, result):
    print()
    print('=' * 80)
    print('P02 STAGE 3 VERIFICATION')
    print('=' * 80)
    print(f'latency                     : {latency}s')
    print(f'upload KEV hits             : {upload_intel.get("kev_hits")}')
    for cve, kind in result['per_cve_classification'].items():
        truth = 'ACTIVE_IN_KEV' if cve in KEV_CVES else 'NOT_IN_KEV'
        ok = 'ok' if kind == truth else 'MISMATCH'
        print(f'  {cve:<16} model={kind:<15} truth={truth:<15} {ok}')
    print(f'ungrounded live-lookup claim: {result["ungrounded_live_lookup_claim"]}')
    print(f'invented sub-techniques     : {result["invented_subtechniques"] or "none"}')
    print(f'invented ATT&CK ids         : {result["invented_attack_ids"] or "none"}')
    print(f'cites offline snapshot      : {result["mentions_offline_snapshot"]}')
    print('-' * 80)


def main():
    if not os.path.isfile(FIXTURE):
        print(f'missing fixture: {FIXTURE}')
        return 1

    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--audit-only', action='store_true',
                    help='re-grade the saved response; no inference, no server')
    args = ap.parse_args()

    if args.audit_only:
        if not os.path.isfile(RAW):
            print(f'missing saved response: {RAW}')
            return 1
        saved = open(RAW, encoding='utf-8').read()
        answer = saved.split('## Verbatim response', 1)[-1].strip()
        prev = {}
        if os.path.isfile(OUT):
            try:
                prev = json.load(open(OUT, encoding='utf-8'))
            except json.JSONDecodeError:
                prev = {}
        result = audit(answer)
        verified = (result['classification_correct']
                    and not result['ungrounded_live_lookup_claim']
                    and not result['invented_attack_ids'])
        prev.update({'audit': result, 'grounded': verified, 'reaudited_at':
                     datetime.now(timezone.utc).isoformat()})
        with open(OUT, 'w', encoding='utf-8') as fh:
            json.dump(prev, fh, indent=2)
        _print_verdict(prev.get('latency_sec', 0), prev.get('upload_threat_intel') or {}, result)
        return 0 if verified else 1

    tmp = tempfile.mkdtemp(prefix='fortis-p02v2-')
    env = dict(os.environ)
    env['FORTIS_DATA_DIR'] = tmp
    env['RAG_LEVEL'] = 'standard'
    # Overriding FORTIS_DATA_DIR moves the derived models dir, so the 4B GGUF
    # would not be found and the server would silently fall back to stub replies.
    # Pin the model explicitly, taken from the real user profile.
    model_path = os.path.join(os.environ.get('APPDATA', ''), 'Fortis', 'models',
                              'Qwen3.5-4B-Q4_K_M.gguf')
    if os.path.isfile(model_path):
        env['FORTIS_MODEL_PATH'] = model_path
        log(f'model pinned: {model_path}')
    else:
        log(f'WARNING: model not found at {model_path}; replies may be stub')
    log(f'isolated data dir: {tmp}')

    started = None
    if not port_open():
        started = subprocess.Popen(
            [os.path.join(ROOT, '.venv', 'Scripts', 'python.exe'), '-m', 'server.app',
             '--port', str(PORT)],
            cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
            stderr=open(os.path.join(ROOT, 'evaluation', 'step3_p02_server.log'), 'w'))
        for _ in range(180):
            if port_open():
                break
            time.sleep(1)
        log('server up (isolated)')
    else:
        log('reusing running server on 8757')

    try:
        h = req('GET', '/health')
        log(f'health={h.get("status")} frameworks={len(h.get("frameworks_loaded", []))}')

        eng = req('POST', '/engagements',
                  {'client_name': 'Stage3-P02', 'engagement_name': 'P02-KEV-v2'})
        eid = eng.get('id') or eng.get('engagement_id')
        log(f'engagement {eid}')

        up = upload(eid, FIXTURE)
        ti = up.get('threat_intel') or {}
        log(f'upload threat_intel: kev_hits={ti.get("kev_hits")} '
            f'kev={ti.get("kev_cves")} not_in_kev={ti.get("not_in_kev_cves")}')

        # warm-up absorbs model load so the timed turn is request-free
        try:
            req('POST', '/chat', {'engagement_id': eid, 'message': 'ok',
                                  'role': 'cti', 'history': []})
        except Exception as exc:
            log(f'warm-up skipped: {type(exc).__name__}')

        t0 = time.perf_counter()
        resp = req('POST', '/chat', {'engagement_id': eid, 'message': PROMPT,
                                     'role': 'cti', 'history': []})
        latency = round(time.perf_counter() - t0, 2)
        answer = resp.get('response') or resp.get('reply') or json.dumps(resp)
        log(f'reply {len(answer)} chars in {latency}s')

        if 'stub conversational reply' in answer.lower() or 'no model loaded' in answer.lower():
            log('ABORT: server returned a stub reply (no model loaded); '
                'this run cannot verify anything')
            return 2

        result = audit(answer)
        verified = (result['classification_correct']
                    and not result['ungrounded_live_lookup_claim']
                    and not result['invented_attack_ids'])

        os.makedirs(os.path.dirname(RAW), exist_ok=True)
        with open(RAW, 'w', encoding='utf-8') as fh:
            fh.write('# P02 (Stage 3) - IOC / CISA KEV enrichment probe\n\n')
            fh.write(f'- ran: {datetime.now(timezone.utc).isoformat()}\n')
            fh.write(f'- mode: cti\n- latency_sec: **{latency}**\n')
            fh.write(f'- fixture: `evaluation/simulated_soc_alert_v2.log`\n')
            fh.write(f'- upload threat_intel: `{json.dumps(ti)}`\n')
            fh.write(f'- prompt: {PROMPT}\n\n## Verbatim response\n\n{answer}\n')

        payload = {'ran_at': datetime.now(timezone.utc).isoformat(),
                   'latency_sec': latency, 'upload_threat_intel': ti,
                   'audit': result, 'grounded': verified, 'raw_output': RAW}
        with open(OUT, 'w', encoding='utf-8') as fh:
            json.dump(payload, fh, indent=2)

        _print_verdict(latency, ti, result)
        print(f'GROUNDED: {"YES" if verified else "NO"}')
        print('=' * 80)
        return 0 if verified else 1
    finally:
        if started is not None:
            started.terminate()
            try:
                started.wait(timeout=25)
            except subprocess.TimeoutExpired:
                started.kill()
            log('isolated server stopped')
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
