#!/usr/bin/env python3
"""Test end-to-end in dry-run: avvia il server su una dir temporanea e prova le API."""
import json, os, subprocess, sys, tempfile, time, traceback, urllib.request, http.cookiejar, shutil

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp(prefix='pafwtest')
os.makedirs(tmp + '/data')
json.dump({"bind": "127.0.0.1", "port": 18443, "data_dir": tmp + '/data', "insecure_http": True,
           "dry_run": True}, open(tmp + '/pafw.conf', 'w'))
import secrets
PW, PW2 = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
env = dict(os.environ, PAFW_HOME=tmp, PAFW_CONF=tmp + '/pafw.conf', PAFW_PASSWORD=PW)
subprocess.check_call([sys.executable, here + '/pafw.py', 'passwd', 'admin', '--role', 'admin'], env=env)
subprocess.check_call([sys.executable, here + '/pafw.py', 'seed-lab'], env=env)
srv = subprocess.Popen([sys.executable, here + '/pafw.py', 'serve'], env=env)
time.sleep(1.2)
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cj))
B = 'http://127.0.0.1:18443'
fails = []

def call(m, p, body=None, expect=200):
    req = urllib.request.Request(B + p, method=m, data=json.dumps(body).encode() if body is not None else None,
                                 headers={'X-PAFW': '1', 'Content-Type': 'application/json'})
    try:
        r = op.open(req); code = r.status; data = json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e:
        code = e.code; data = json.loads(e.read() or b'{}')
    ok = (code == expect)
    print(('OK  ' if ok else 'FAIL'), m, p, code, (json.dumps(data)[:110] if not ok else ''))
    if not ok: fails.append((m, p, code, data))
    return data

try:
    call('GET', '/api/config', expect=401)
    call('POST', '/api/login', {"user": "admin", "password": secrets.token_urlsafe(12)}, expect=401)
    call('POST', '/api/login', {"user": "admin", "password": PW})
    cfg = call('GET', '/api/config')
    rev = cfg['rev']
    # CSRF: senza header
    req = urllib.request.Request(B + '/api/config/revert', method='POST', data=b'{}')
    try: op.open(req); print('FAIL csrf'); fails.append('csrf')
    except urllib.error.HTTPError as e: print('OK   CSRF bloccato', e.code)
    # commit senza anti-lockout deve fallire? la zona outside ha ssh+gui => ok. Prima test: rimuovo mgmt
    z = json.loads(json.dumps(cfg['config']['zones'])); 
    for x in z: x['mgmt'] = {"ssh": False, "gui": False, "icmp": False, "sources": []}
    r = call('PUT', '/api/config/zones', {"rev": rev, "data": z}); rev = r['rev']
    d = call('POST', '/api/commit', {"comment": "x", "push": False}, expect=400)
    print('     anti-lockout:', d.get('errors'))
    # ripristina
    for x in z:
        if x['name'] == 'outside': x['mgmt'] = {"ssh": True, "gui": True, "icmp": True, "sources": []}
    r = call('PUT', '/api/config/zones', {"rev": rev, "data": z}); rev = r['rev']
    # rev vecchia -> 409
    call('PUT', '/api/config/zones', {"rev": 1, "data": z}, expect=409)
    # riferimento rotto -> 400
    rules = json.loads(json.dumps(r['config']['rules'])); rules[0]['source'] = ['non-esiste']
    call('PUT', '/api/config/rules', {"rev": rev, "data": rules}, expect=400)
    # nuova regola senza id -> id assegnato
    rules = json.loads(json.dumps(r['config']['rules']))
    rules.insert(0, {"name": "BLOCCA-SSH-102", "from": ["LAN"], "source": ["net-VLAN102"], "to": ["outside"],
                     "destination": ["any"], "service": ["ssh"], "action": "reject", "log": True})
    r = call('PUT', '/api/config/rules', {"rev": rev, "data": rules}); rev = r['rev']
    print('     id nuova regola:', r['config']['rules'][0]['id'])
    st = call('GET', '/api/status'); print('     dirty:', st['dirty'], 'never_committed:', st['never_committed'])
    pv = call('GET', '/api/preview'); print('     preview errors:', pv['errors'], '| righe:', len(pv['rules'].splitlines()))
    # peer
    s = json.loads(json.dumps(r['config']['settings'])); s['peers'] = [{"name": "node02", "host": "10.0.0.2", "user": "root", "port": 22}]
    r = call('PUT', '/api/config/settings', {"rev": rev, "data": s}); rev = r['rev']
    # commit immediato (niente safe-mode), stato del commit e Tasks
    c = call('POST', '/api/commit', {"comment": "primo commit", "push": True}); print('     ', str(c)[:150])
    assert c['status'] == 'committed'
    cs = call('GET', '/api/commit/status'); print('     commit status:', cs['result'], [x['state'] for x in cs['steps']])
    assert cs['running'] is False and cs['result'] in ('ok', 'warning')
    call('POST', '/api/commit/confirm', expect=404)
    call('POST', '/api/commit/cancel', expect=404)
    st = call('GET', '/api/status'); print('     dirty dopo commit:', st['dirty'], 'drift:', st['drift'])
    assert not st['dirty'] and 'pending_confirm' not in st
    rules = json.loads(json.dumps(r['config']['rules'])); rules[1]['disabled'] = True
    r = call('PUT', '/api/config/rules', {"rev": rev, "data": rules}); rev = r['rev']
    call('POST', '/api/config/revert')
    st = call('GET', '/api/status'); assert not st['dirty']
    rev = call('GET', '/api/config')['rev']; r = call('GET', '/api/config')
    tk = call('GET', '/api/tasks'); print('     tasks:', [(x['type'], x['result']) for x in tk['tasks']][:4])
    assert tk['tasks'] and tk['tasks'][0]['type'] == 'Commit'
    call('POST', '/api/login/sso', {"token": "x" * 43}, expect=401)
    call('POST', '/api/login/sso', {"token": ["a"]}, expect=401)
    for p in ('/api/system', '/api/interfaces', '/api/stats', '/api/live', '/api/logs', '/api/history', '/api/audit', '/api/users', '/api/session'):
        call('GET', p)
    call('POST', '/api/peers/test', {})
    call('POST', '/api/users', {"name": "ro", "password": PW2, "role": "readonly"})
    # --- rinomina, export/import, NAT, import legacy, riserva, hit
    c = call('GET', '/api/config'); rev = c['rev']
    rn = call('POST', '/api/rename', {"rev": rev, "kind": "address", "old": "net-VLAN101", "new": "rete-vlan101"}); rev = rn['rev']
    print('     rename: riferimenti aggiornati =', rn['updated_refs'])
    call('POST', '/api/rename', {"rev": rev, "kind": "address", "old": "rete-vlan101", "new": "any"}, expect=400)
    call('POST', '/api/rename', {"rev": rev, "kind": "zone", "old": "NOZONE", "new": "x"}, expect=400)
    ex = call('GET', '/api/export?which=candidate'); assert ex['format'] == 'pafw-config'
    im = call('POST', '/api/import-config', {"rev": rev, "data": ex}); rev = im['rev']
    call('POST', '/api/import-config', {"rev": rev, "data": {"foo": 1}}, expect=400)
    nat = [{"name": "lan-out", "from": ["any"], "to": [ex['config']['zones'][1]['name']], "source": ["any"], "destination": ["any"],
            "service": ["any"], "src_trans": {"type": "dynamic-ip-and-port", "translated": "interface"}, "dst_trans": {"type": "none"}, "description": ""}]
    r = call('PUT', '/api/config/nat_rules', {"rev": rev, "data": nat}); rev = r['rev']
    print('     nat rule id:', r['config']['nat_rules'][0]['id'])
    nat[0]['from'] = [ex['config']['zones'][0]['name']]
    call('PUT', '/api/config/nat_rules', {"rev": rev, "data": nat}, expect=400)
    s2 = json.loads(json.dumps(r['config']['settings'])); s2['manage_nat'] = True
    s2['peers'] = [{"name": "node03-riserva", "host": "10.9.9.9", "user": "root", "port": 22, "reserve": True}]
    r = call('PUT', '/api/config/settings', {"rev": rev, "data": s2}); rev = r['rev']
    pv = call('GET', '/api/preview'); print('     preview: changes =', len(pv['changes']), '| *nat nel ruleset:', '*nat' in pv['rules'])
    pt = call('POST', '/api/peers/test', {}); print('     test peer riserva:', [x['msg'] for x in pt['results']])
    lg = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n-A FORWARD -i ethA -o ethB -s 10.1.0.0/24 -p tcp -m multiport --dports 80,443 -j ACCEPT\n-A FORWARD -i ethB -o ethA ! -s 10.2.0.0/24 -j ACCEPT\n-A INPUT -s 10.9.0.0/24 -j ACCEPT\nCOMMIT\n*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -o ethB -j MASQUERADE\nCOMMIT\n"
    lr = call('POST', '/api/import/legacy', {"source": "text", "text": lg, "apply": False}); st = lr['report']['stats']
    print('     import (anteprima):', st['forward_converted'], 'convertite,', st['forward_raw'], 'grezze,', st['nat_converted'], 'nat')
    lr = call('POST', '/api/import/legacy', {"source": "text", "text": lg, "apply": True, "rev": rev}); rev = lr['rev']
    call('POST', '/api/import/legacy', {"source": "text", "text": "ciao", "apply": False}, expect=400)
    call('POST', '/api/stats/reset', {})
    sx = call('GET', '/api/stats'); print('     hits since:', sx['since'] is not None)
    # AD: config valida/invalida, test login con server irraggiungibile, readonly non vede /api/auth
    a = call('GET', '/api/auth'); print('     auth abilitato:', a['enabled'])
    call('PUT', '/api/auth', {"enabled": True, "servers": [], "base_dn": "x"}, expect=400)
    call('PUT', '/api/auth', {"enabled": True, "servers": ["127.0.0.1"], "port": 1, "tls": "none", "verify": False, "upn_suffix": "example.com",
                              "base_dn": "DC=example,DC=com", "group_admin": "CN=A,DC=example,DC=com", "group_readonly": "CN=R,DC=example,DC=com", "timeout": 2})
    t = call('POST', '/api/auth/test', {"config": {"servers": ["127.0.0.1"], "port": 1, "tls": "none", "verify": False, "upn_suffix": "example.com", "base_dn": "DC=example,DC=com", "group_admin": "CN=A,DC=example,DC=com"}, "user": "x", "password": secrets.token_urlsafe(12)})
    print('     test AD irraggiungibile ->', t['ok'], t.get('error'))
    call('POST', '/api/logout', {})
    # AD giu': login locale ancora valido (break-glass), utente AD respinto senza crash
    call('POST', '/api/login', {"user": "fantasma", "password": secrets.token_urlsafe(12)}, expect=401)
    call('POST', '/api/login', {"user": "ro", "password": PW2})
    call('GET', '/api/auth', expect=403)
    call('PUT', '/api/config/zones', {"rev": 1, "data": []}, expect=403)
    call('GET', '/api/config')
    # management (chain INPUT) con IP scritti a mano: devono diventare -s / iprange validi
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import engine
    mc = engine.default_config(); engine.upgrade(mc); mc['zones'] = [{"name": "A", "interfaces": ["eth0"], "mgmt": {}}]
    mc['settings']['management'] = [{"name": "m", "iface": "eth0", "sources": ["10.100.0.0/22"], "gui": True}]
    mt = engine.build(mc, {"gui_port": 8443, "ipset_available": True})[0]
    if '-A INPUT -i eth0 -s 10.100.0.0/22 -p tcp --dport 8443' not in mt or not engine.gui_allows(mc, '10.100.1.1') or engine.gui_allows(mc, '8.8.8.8'):
        fails.append('management'); print('FAIL management')
except Exception as e:          # un errore imprevisto deve far fallire il test, non passare in silenzio
    traceback.print_exc()
    fails.append(repr(e))
finally:
    srv.terminate()
    print('\nFALLITI:', len(fails)); 
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if fails else 0)
