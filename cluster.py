"""
pafw - alta disponibilita' del cluster.

- la GUI gira su nodo primario e secondario; il nodo "spare" (riserva) riceve solo NAT e rotte, mai regole di filtro
- si modifica solo dal nodo che ha il VIP; configurazione, utenti e storico vengono replicati sull'altro nodo GUI
- ogni configurazione ha una versione (commit_rev, gen, ts): vince sempre la piu' alta, cosi' un nodo che torna
  dopo essere stato spento non puo' sovrascrivere il cluster con dati vecchi
- il trasporto e' SSH con comando forzato (pafw-apply) sull'interfaccia HA
"""
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import sys
import threading
import time
from contextlib import contextmanager

import engine

P = None                       # modulo pafw (iniettato da pafw.py, evita un secondo import)
STATE = {"t": 0, "nodes": {}}  # ultimo stato letto dai peer
REFRESH_LOCK = threading.Lock()
_LOCAL = {"t": 0, "key": None, "st": {}}
TICK_LOCK = threading.RLock()
WAKE = threading.Event()
SYNC_FILES = ('candidate.json', 'running.json', 'running.v4', 'running.ipset', 'users.json', 'auth.json')
NAT_FLUSH = ("*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n"
             ":POSTROUTING ACCEPT [0:0]\nCOMMIT\n")
HISTORY_KEEP = 50


def bind(module):
    global P
    P = module


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _path(name):
    return os.path.join(P.CONF['data_dir'], name)


# --------------------------------------------------------------- identita' e versione

def config():
    """Definizione del cluster (dal candidate) o None."""
    return engine.cluster_of(P.load_candidate()['config'])


def node_name():
    return P.CONF.get('node', '')


def me(cl):
    return next((n for n in cl['nodes'] if n['name'] == node_name()), None) if cl else None


def enabled():
    cl = config()
    return bool(cl and me(cl))


def version():
    v = P.read_json(_path('cluster_state.json')) or {}
    return {"commit_rev": int(v.get('commit_rev', 0)), "gen": int(v.get('gen', 0)), "ts": float(v.get('ts', 0))}


def vkey(v):
    return (int(v.get('commit_rev', 0)), int(v.get('gen', 0)), float(v.get('ts', 0)))


def changed(commit=False):
    """Da chiamare a ogni modifica di configurazione/utenti/commit fatta su QUESTO nodo."""
    if not P.CONF.get('node'):
        return
    v = version()
    peers = [n.get('version') or {} for n in STATE['nodes'].values()]
    if commit:
        v['commit_rev'] = max([v['commit_rev']] + [int(x.get('commit_rev', 0)) for x in peers]) + 1
    v['gen'] = max([v['gen']] + [int(x.get('gen', 0)) for x in peers]) + 1
    v['ts'] = time.time()
    P.write_atomic(_path('cluster_state.json'), json.dumps(v))
    WAKE.set()


def local_ips():
    if P.CONF.get('fake_ips') is not None:        # test
        f = P.CONF['fake_ips']
        if isinstance(f, str):
            return set(P.read_file(f).split())
        return set(f)
    rc, out, _ = P.run(['ip', '-4', '-o', 'addr', 'show'])
    return set(re.findall(r'inet (\d+\.\d+\.\d+\.\d+)/', out)) if rc == 0 else set()


def local_cidrs(cl):
    """Indirizzi del nodo (ip/prefisso), VIP esclusi."""
    rc, out, _ = P.run(['ip', '-4', '-o', 'addr', 'show'])
    return [c for c in re.findall(r'inet (\d+\.\d+\.\d+\.\d+/\d+)', out) if c.split('/')[0] not in cl.get('vips', []) and not c.startswith('127.')] if rc == 0 else []


def peer_gui_ip(status, local, cl):
    """IP del peer sulla stessa rete dell'indirizzo con cui il browser sta usando questo nodo."""
    mine = next((c for c in local_cidrs(cl) if c.split('/')[0] == local), None)
    if not mine:
        return ''
    net = ipaddress.ip_network(mine, strict=False)
    for c in status.get('ips') or []:
        try:
            ip = ipaddress.ip_address(str(c).split('/')[0])
        except ValueError:
            continue
        if ip in net and str(ip) not in cl.get('vips', []) and str(ip) != local:
            return str(ip)
    return ''


def _sso_file():
    return os.path.join(os.path.dirname(P.PATHS['users.json']), 'sso.json')


@contextmanager
def _sso_lock():
    with open(_sso_file() + '.lock', 'a') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def sso_put(d):
    """Lato peer (arriva solo dal canale SSH del cluster): registra l'impronta di un token monouso."""
    if not (isinstance(d, dict) and re.fullmatch(r'[0-9a-f]{64}', str(d.get('hash', ''))) and d.get('role') in ('admin', 'readonly')
            and d.get('source') in ('local', 'ad') and isinstance(d.get('user'), str) and 1 <= len(d['user']) <= 64):
        return False
    with _sso_lock():
        now = time.time()
        rows = [r for r in P.read_json(_sso_file(), []) if r.get('exp', 0) > now][-20:]
        rows.append({"hash": d['hash'], "user": d['user'], "role": d['role'], "source": d['source'],
                     "exp": now + min(max(int(d.get('ttl', 60)), 1), 60)})
        P.write_atomic(_sso_file(), json.dumps(rows))
    t = d.get('task')
    if isinstance(t, dict) and re.fullmatch(r'[0-9a-f]{16}', str(t.get('id', ''))):
        P.task_add('HA switch', str(t.get('user', ''))[:64], str(t.get('result', ''))[:10], str(t.get('detail', ''))[:600], t['id'])
    return True


def sso_take(token):
    """Consuma il token: vale una volta sola e solo entro la scadenza."""
    h = hashlib.sha256(token.encode()).hexdigest()
    if not os.path.exists(_sso_file()):
        return None
    with _sso_lock():
        now = time.time()
        rows = P.read_json(_sso_file(), [])
        hit = next((r for r in rows if r.get('hash') == h), None)
        P.write_atomic(_sso_file(), json.dumps([r for r in rows if r is not hit and r.get('exp', 0) > now]))
    return hit if hit and hit.get('exp', 0) > now else None


def holds_vip(cl):
    return bool(set(cl.get('vips', [])) & local_ips())


# --------------------------------------------------------------- stato locale

def _routes_ok(cfg):
    lines = engine.route_lines(cfg)
    if not lines or P.CONF['dry_run']:
        return True
    live = {}
    for ln in P.routes_live().splitlines():
        t = ln.split()
        if t:
            d = {t[i]: t[i + 1] for i in range(1, len(t) - 1) if t[i] in ('via', 'dev', 'metric')}
            live.setdefault(t[0], []).append(d)
    for ln in lines:
        dest, gw, dev, metric = ln.split()
        cand = live.get(dest, []) + live.get(dest[:-3] if dest.endswith('/32') else dest, [])
        if not any((gw == '-' or d.get('via') == gw) and (dev == '-' or d.get('dev') == dev) for d in cand):
            return False
    return True


def local_status():
    cl = config() or {"vips": []}
    r = P.load_running()
    st = {"app": engine.VERSION, "version": version(), "holds_vip": holds_vip(cl), "running": "", "live": "none",
          "routes": "none", "pending": False, "name": node_name(), "ips": local_cidrs(cl)}
    if r:
        st['running'] = sha(engine.cfg_json(r['config']))
        try:
            now = P.engine.normalize_save(P.ipt_save(P.tables_for(r['config'])))
            st['live'] = 'ok' if now == P.read_file(P.PATHS['applied.norm']) + "\n" else 'drift'
        except Exception:
            st['live'] = 'drift'
        st['routes'] = 'ok' if _routes_ok(r['config']) else 'diff'
    return st


def local_status_cached(fresh=False, ttl=5):
    """Stato di questo nodo per le pagine (iptables-save costa: non va rifatto a ogni richiesta)."""
    try:
        key = os.path.getmtime(P.PATHS['running.json'])
    except OSError:
        key = None
    if fresh or _LOCAL['key'] != key or time.time() - _LOCAL['t'] > ttl:
        _LOCAL.update(t=time.time(), key=key, st=local_status())
    return _LOCAL['st']


# --------------------------------------------------------------- trasporto

def call(node, args, inp=None, timeout=45):
    """Esegue pafw-apply sul nodo. -> (rc, out, err)"""
    remote = [P.peer_apply_path()] + args
    tmpl = P.CONF.get('peer_cmd')      # test: comando locale al posto di ssh
    if tmpl:
        return P.run([x.replace('{node}', node['name']) for x in tmpl] + args, inp=inp, timeout=timeout)
    p = {"host": node['ip'], "port": node.get('ssh_port', 22), "user": node.get('user', 'root')}
    return P.run(P.ssh_cmd(p, ' '.join(remote)), inp=inp, timeout=timeout)


def probe(node, cl):
    args = ['--status']
    if cl.get('vips'):
        args.append(','.join(cl['vips']))
    rc, out, err = call(node, args, timeout=15)
    if rc == 0:
        try:
            d = json.loads(out.strip().splitlines()[-1])
            d['reachable'] = True
            return d
        except (ValueError, IndexError):
            err = 'risposta non valida: %s' % out[:120]
    return {"reachable": False, "error": (err or out).strip()[:200] or 'non raggiungibile'}


def refresh():
    cl = config()
    if not cl:
        STATE.update(t=time.time(), nodes={})
        return
    started = time.time()
    with REFRESH_LOCK:
        if STATE.get('started', 0) > started:   # una lettura partita dopo la nostra richiesta e' gia' finita
            return
        began = time.time()
        others = [n for n in cl['nodes'] if n['name'] != node_name()]
        res = {}
        ts = [threading.Thread(target=lambda n=n: res.__setitem__(n['name'], probe(n, cl)), daemon=True) for n in others]
        for t in ts:                   # in parallelo: un nodo lento o spento non si somma agli altri
            t.start()
        for t in ts:
            t.join()
        STATE.update(t=time.time(), started=began, nodes=res)


def refresh_later():
    """Aggiorna in sottofondo: le pagine usano l'ultimo stato letto e non restano ad aspettare SSH."""
    if not REFRESH_LOCK.locked():
        threading.Thread(target=refresh, daemon=True).start()


def gui_peers(cl):
    return [n for n in cl['nodes'] if n['name'] != node_name() and n['role'] != 'spare']


def newer_peer(cl):
    mine = vkey(version())
    best = None
    for n in gui_peers(cl):
        s = STATE['nodes'].get(n['name']) or {}
        if s.get('reachable') and vkey(s.get('version') or {}) > mine and (best is None or vkey(s['version']) > vkey(best[1]['version'])):
            best = (n, s)
    return best


def writable():
    """(bool, motivo) - si modifica solo dal nodo attivo."""
    cl = config()
    if not cl:
        return True, ''
    my = me(cl)
    if not my:
        return True, ''
    if my['role'] == 'spare':
        return False, 'nodo di riserva'
    if time.time() - STATE['t'] > 30:
        refresh()
    np = newer_peer(cl)
    if np:
        return False, "%s ha una configurazione piu' recente: sincronizzazione in corso" % np[0]['name']
    if holds_vip(cl):
        return True, ''
    peers = gui_peers(cl)
    alive = [(n, STATE['nodes'].get(n['name']) or {}) for n in peers]
    alive = [(n, s) for n, s in alive if s.get('reachable')]
    owner = next((n for n, s in alive if s.get('holds_vip')), None)
    if owner:
        return False, "il nodo attivo (con il VIP) e' %s: modifica da li'" % owner['name']
    if alive and my['role'] != 'primary':
        return False, "nessun nodo ha il VIP: si modifica dal nodo primario"
    return True, ''


# --------------------------------------------------------------- esportazione / importazione dello stato

def export_state():
    files = {}
    for name in SYNC_FILES:
        try:
            with open(_path(name)) as f:
                files[name] = f.read()
        except OSError:
            pass
    hist = {}
    hdir = _path('history')
    for fn in sorted(os.listdir(hdir))[-HISTORY_KEEP:]:
        if fn.endswith('.json'):
            with open(os.path.join(hdir, fn)) as f:
                hist[fn] = f.read()
    return {"app": engine.VERSION, "from": node_name(), "version": version(), "files": files, "history": hist}


@contextmanager
def file_lock():
    with open(_path('sync.lock'), 'w') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def _own_data():
    """pafw-apply gira come root: i file devono restare dell'utente del servizio."""
    if os.geteuid() != 0:
        return
    d = P.CONF['data_dir']
    st = os.stat(d)
    for base, dirs, files in os.walk(d):
        for n in dirs + files:
            try:
                os.lchown(os.path.join(base, n), st.st_uid, st.st_gid)
            except OSError:
                pass


def import_state(data):
    """Applica lo stato ricevuto dal peer: file + (se serve) ruleset e rotte. -> (ok, messaggio)"""
    if not isinstance(data, dict) or not isinstance(data.get('files'), dict):
        return False, 'dati non validi'
    if data.get('app') != engine.VERSION:
        return False, 'versioni diverse del tool (%s qui, %s dal peer): aggiorna entrambi i nodi' % (engine.VERSION, str(data.get('app'))[:12])
    try:
        with file_lock(), P.LOCK:
            if vkey(data['version']) < vkey(version()):
                return False, "questo nodo ha una configurazione piu' recente: non sovrascritta"
            files = {k: v for k, v in data['files'].items() if k in SYNC_FILES and isinstance(v, str)}
            newrun = json.loads(files['running.json']) if 'running.json' in files else None
            apply = False
            if newrun:
                engine.upgrade(newrun['config'])
                # un commit fatto prima del cluster non ha le regole della zona HA: si copia ma non si applica,
                # altrimenti richiuderebbe il canale di sync (vale fino al primo commit v0.7)
                pre_ha = not engine.cluster_of(newrun['config'])
                errs, _ = engine.validate(newrun['config'])
                if errs:
                    return False, 'configurazione ricevuta non valida: %s' % errs[0]
                st = local_status()
                # stessa configurazione ma regole generate diversamente (dopo un aggiornamento): vanno riapplicate
                rules = lambda t: [x for x in t.splitlines() if not x.startswith('#')]
                changed = 'running.v4' in files and rules(files['running.v4']) != rules(P.read_file(_path('running.v4')))
                apply = not pre_ha and (changed or st['running'] != sha(engine.cfg_json(newrun['config'])) or st['live'] != 'ok' or st['routes'] == 'diff')
            if apply:
                P.write_atomic(_path('incoming.v4'), files.get('running.v4', ''))
                P.write_atomic(_path('incoming.ipset'), files.get('running.ipset', ''))
                ok, msg = P.ipset_apply(_path('incoming.ipset'))
                if not ok:
                    return False, 'ipset: %s' % msg
                ok, msg = P.ipt_test(_path('incoming.v4'))
                if not ok:
                    return False, 'iptables-restore --test: %s' % msg
                P.hits_sample()
                P.write_atomic(P.PATHS['previous.v4'], P.ipt_save(P.tables_for(newrun['config'])))
                ok, msg = P.ipt_apply(_path('incoming.v4'))
                if not ok:
                    P.ipt_apply(P.PATHS['previous.v4'])
                    return False, 'applicazione regole: %s' % msg
                rok, rmsg = P.routes_apply_local(newrun['config'])
            for name, text in files.items():
                P.write_atomic(_path(name), text)
            for fn, text in (data.get('history') or {}).items():
                if re.match(r'^\d{5}-\d{8}-\d{6}\.json\Z', fn) and isinstance(text, str):
                    P.write_atomic(os.path.join(_path('history'), fn), text)
            P.write_atomic(_path('cluster_state.json'), json.dumps(data['version']))
            if apply:
                P.ipset_gc()
                try:
                    P.write_atomic(P.PATHS['applied.norm'], engine.normalize_save(P.ipt_save(P.tables_for(newrun['config']))))
                    P.hits_cleanup(newrun['config'])
                except Exception:
                    pass
                P.audit('cluster', 'sync-received', 'da %s%s' % (str(data.get('from'))[:60], '' if rok else ' (rotte: %s)' % rmsg))
                if not rok:
                    return False, 'regole applicate ma rotte no: %s' % rmsg
            return True, 'configurazione allineata' + (' e regole applicate' if apply else '')
    finally:
        _own_data()


# --------------------------------------------------------------- push verso i nodi

def spare_expected(running_cfg):
    nat = engine.nat_only(P.read_file(P.PATHS['running.v4']) + "\n")
    lines = engine.route_lines(running_cfg)
    routes = ''.join(x + '\n' for x in lines)
    return nat, routes


def spare_in_sync(s, running_cfg):
    nat, routes = spare_expected(running_cfg)
    nat_ok = s.get('nat') == sha(nat) if nat else s.get('nat') in ('', sha(NAT_FLUSH))
    routes_ok = s.get('routes') == sha(routes) if routes else s.get('routes') in ('', sha(''))
    return nat_ok, routes_ok


def push_node(node, cl=None):
    """Allinea un nodo. -> {peer, ok, msg}"""
    cl = cl or config()
    r = P.load_running()
    if node['role'] == 'spare':
        if not r:
            return {"peer": node['name'], "ok": True, "msg": "nessun commit da inviare"}
        nat, routes = spare_expected(r['config'])
        s = STATE['nodes'].get(node['name']) or {}
        if not nat and s.get('nat') not in ('', None):
            nat = NAT_FLUSH
        rc, out, err = 0, 'nessun NAT', ''
        if nat:
            sets = P.read_file(P.PATHS['running.ipset'])
            rc, out, err = call(node, [], inp=(sets + "\n" if sets else '') + "@@RULES@@\n" + nat)
        if rc == 0:
            rc, out2, err = call(node, ['--routes'], inp=routes)
            out = (out.strip() + ' · ' + out2.strip()).strip(' ·')
        ok = rc == 0
        res = {"peer": node['name'], "ok": ok, "msg": ('riserva: solo NAT e rotte · ' if ok else '') + (err or out).strip()[:200]}
    else:
        rc, out, err = call(node, ['--state-push'], inp=json.dumps(export_state()), timeout=90)
        res = {"peer": node['name'], "ok": rc == 0, "msg": (err or out).strip()[:250] or 'ok'}
    P.audit('system', 'push', '%s ok=%s %s' % (node['name'], res['ok'], res['msg'][:100]))
    return res


def push_all():
    """Dopo un commit (o 'Sync to peer')."""
    with TICK_LOCK:
        cl = config()
        if not cl:
            return []
        refresh()
        res = [push_node(n, cl) for n in cl['nodes'] if n['name'] != node_name()]
        refresh()
        return res


def pull_from(node):
    rc, out, err = call(node, ['--state-pull'], timeout=90)
    if rc != 0:
        return False, (err or out).strip()[:200]
    try:
        data = json.loads(out)
    except ValueError:
        return False, 'risposta non valida'
    return import_state(data)


def tick():
    """Un giro di controllo: scarica se il peer e' piu' avanti, riallinea chi e' rimasto indietro (se attivo)."""
    with TICK_LOCK:
        cl = config()
        if not cl or not me(cl):
            return
        refresh()
        np = newer_peer(cl)
        if np:
            ok, msg = pull_from(np[0])
            P.audit('cluster', 'sync-pull', '%s ok=%s %s' % (np[0]['name'], ok, msg))
            refresh()
            return
        if not writable()[0]:
            return
        mine = version()
        r = P.load_running()
        did = False
        for n in cl['nodes']:
            s = STATE['nodes'].get(n['name']) or {}
            if n['name'] == node_name() or not s.get('reachable'):
                continue
            if n['role'] == 'spare':
                if r and not all(spare_in_sync(s, r['config'])):
                    push_node(n, cl)
                    did = True
            elif vkey(s.get('version') or {}) < vkey(mine):
                push_node(n, cl)
                did = True
        if did:
            refresh()


def loop(interval=15):
    while True:
        try:
            tick()
        except Exception as e:     # il controllo non deve mai fermarsi
            print('cluster: %s' % e, file=sys.stderr)
        WAKE.wait(interval)
        if WAKE.is_set():
            time.sleep(1.5)        # raggruppa modifiche ravvicinate
            WAKE.clear()


# --------------------------------------------------------------- vista per la dashboard

def overview(fresh=False):
    cl = config()
    if not cl or not me(cl):
        return {"enabled": False, "writable": True, "reason": ''}
    if fresh or not STATE['t']:
        refresh()
    elif time.time() - STATE['t'] > 10:
        refresh_later()
    r = P.load_running()
    mine = local_status_cached(fresh)
    nodes, worst = [], 'green'
    rank = {'green': 0, 'yellow': 1, 'red': 2}
    for n in cl['nodes']:
        local = n['name'] == node_name()
        s = dict(mine, reachable=True) if local else (STATE['nodes'].get(n['name']) or {"reachable": False})
        info = {"name": n['name'], "ip": n['ip'], "role": n['role'], "me": local, "reachable": bool(s.get('reachable')),
                "holds_vip": bool(s.get('holds_vip')), "error": s.get('error', ''), "config": 'unknown', "rules": '-',
                "routes": '-', "app": s.get('app', '')}
        color = 'green'
        if not info['reachable']:
            color, info['config'] = 'red', 'unreachable'
        elif n['role'] == 'spare':
            info['rules'] = 'no-rules'
            if r:
                nat_ok, rt_ok = spare_in_sync(s, r['config'])
                info['config'] = 'synchronized' if nat_ok else 'not synchronized'
                info['routes'] = 'ok' if rt_ok else 'different'
                color = 'green' if nat_ok and rt_ok else 'yellow'
        else:
            same = s.get('running') == mine['running'] and s.get('app') == mine['app'] and vkey(s.get('version') or {}) == vkey(mine['version'])
            info['config'] = 'synchronized' if same else 'not synchronized'
            info['rules'] = {'ok': 'ok', 'drift': 'modified outside GUI', 'none': 'no commit'}.get(s.get('live'), '-')
            info['routes'] = {'ok': 'ok', 'diff': 'different', 'none': '-'}.get(s.get('routes'), '-')
            if not same or s.get('live') == 'drift' or s.get('routes') == 'diff':
                color = 'yellow'
        info['color'] = color
        if rank[color] > rank[worst]:
            worst = color
        nodes.append(info)
    w, why = writable()
    return {"enabled": True, "nodes": nodes, "overall": worst, "writable": w, "reason": why, "me": node_name(),
            "vips": cl.get('vips', []), "spare_active": any(x['holds_vip'] and x['role'] == 'spare' for x in nodes),
            "checked": int(time.time() - STATE['t'])}


# --------------------------------------------------------------- lato peer (chiamato da pafw-apply, come root)

def peer_main(argv):
    try:
        return _peer_main(argv[0])
    finally:
        _own_data()      # pafw-apply e' root: nessun file in data deve restare illeggibile al servizio


def _peer_main(cmd):
    if cmd == 'status':
        print(json.dumps(local_status()))
    elif cmd == 'pull':
        sys.stdout.write(json.dumps(export_state()))
    elif cmd == 'sso':
        try:
            ok = sso_put(json.loads(sys.stdin.read(10000)))
        except ValueError:
            ok = False
        print('ok' if ok else 'richiesta non valida', file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2
    elif cmd == 'push':
        raw = sys.stdin.read(30_000_000)
        try:
            data = json.loads(raw)
        except ValueError:
            print('dati non validi', file=sys.stderr)
            return 2
        ok, msg = import_state(data)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 4
    else:
        return 2
    return 0
