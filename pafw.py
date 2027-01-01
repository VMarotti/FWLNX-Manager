#!/usr/bin/env python3
"""
pafw - GUI di gestione firewall iptables a zone (zone, oggetti,
policy zona->zona, candidate/running config, commit, push ai peer).

Solo libreria standard Python 3.9+.

Uso:
  pafw.py serve                      avvia il server (HTTPS)
  pafw.py logd                       salva su disco il log traffico (servizio pafw-logd)
  pafw.py passwd <utente> [--role admin|readonly]
  pafw.py seed-lab                   carica la configurazione demo del lab nel candidate
  pafw.py gen [--running]            stampa il ruleset generato
"""
import getpass
import hashlib
import hmac
import http.cookies
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

APP_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_DIR)
import engine  # noqa: E402
import ldapauth  # noqa: E402
import importer  # noqa: E402
import cluster  # noqa: E402
import logstore  # noqa: E402

BASE = os.environ.get('PAFW_HOME', '/configurazioni/pafw-gui')
CONF_PATH = os.environ.get('PAFW_CONF', os.path.join(BASE, 'pafw.conf'))
DEFAULT_CONF = {
    "bind": "0.0.0.0",
    "port": 8443,
    "data_dir": os.path.join(BASE, 'data'),
    "tls_cert": os.path.join(BASE, 'tls', 'cert.pem'),
    "tls_key": os.path.join(BASE, 'tls', 'key.pem'),
    "ssh_key": os.path.join(BASE, 'ssh', 'id_ed25519'),
    "session_minutes": 30,
    "dry_run": False,
    "insecure_http": False,
}
LOCK = threading.RLock()
SESSIONS = {}
FAILS = {}
CONF = dict(DEFAULT_CONF)
PATHS = {}


# ----------------------------------------------------------------------------
# configurazione locale e file
# ----------------------------------------------------------------------------

def load_conf():
    global CONF
    CONF = dict(DEFAULT_CONF)
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH) as f:
            CONF.update(json.load(f))
    if os.environ.get('PAFW_DRYRUN'):
        CONF['dry_run'] = True
    d = CONF['data_dir']
    os.makedirs(os.path.join(d, 'history'), exist_ok=True)
    for k in ('candidate.json', 'running.json', 'running.v4', 'previous.v4', 'candidate.v4', 'applied.norm',
              'candidate.ipset', 'running.ipset', 'auth.json', 'hits.json',
              'users.json', 'audit.log', 'pending.json', 'fake_live.v4', 'fake.log'):
        PATHS[k] = os.path.join(d, k)
    PATHS['history'] = os.path.join(d, 'history')
    global KNOWN_HOSTS
    KNOWN_HOSTS = os.path.join(os.path.dirname(CONF['ssh_key']), 'known_hosts')
    if not re.match(r'^[A-Za-z0-9_./-]+\Z', d):
        raise SystemExit("data_dir contiene caratteri non ammessi")


def write_atomic(path, data, mode=0o600):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def audit(user, action, detail='', ip=''):
    line = json.dumps({"ts": datetime.now().isoformat(timespec='seconds'), "user": user, "ip": ip,
                       "action": action, "detail": detail}, ensure_ascii=False)
    with open(PATHS['audit.log'], 'a') as f:
        f.write(line + "\n")


def have_ipset():
    return bool(shutil.which('ipset'))


def env():
    return {"gui_port": CONF['port'], "ipset_available": have_ipset() or CONF['dry_run']}


KNOWN_HOSTS = ''  # impostato in load_conf()


# ----------------------------------------------------------------------------
# iptables (con dry-run)
# ----------------------------------------------------------------------------

def run(cmd, inp=None, timeout=25, env=None):
    try:
        p = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, '', 'comando non trovato: %s' % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout: %s' % ' '.join(cmd[:2])


STUB_SAVE = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"


def ipt_save(tables=('filter', 'nat')):
    """iptables-save -c delle tabelle indicate (la nat solo se esiste/leggibile)."""
    if CONF['dry_run']:
        try:
            with open(PATHS['fake_live.v4']) as f:
                return f.read()
        except OSError:
            return STUB_SAVE
    out_all = ''
    for t in tables:
        rc, out, err = run(['iptables-save', '-c', '-t', t])
        if rc != 0:
            if t == 'filter':
                raise RuntimeError("iptables-save: %s" % err.strip())
            continue
        out_all += out
    return out_all


def tables_for(cfg):
    return ('filter', 'nat') if cfg and (cfg.get('settings') or {}).get('manage_nat') else ('filter',)


def ipt_test(path):
    if CONF['dry_run'] and not have_ipset():
        try:
            with open(path) as f:
                if '--match-set' in f.read():
                    return True, 'test saltato: ipset assente (dry-run)'
        except OSError:
            pass
    if not shutil.which('iptables-restore'):
        if CONF['dry_run']:
            return True, 'iptables-restore assente (dry-run): validazione saltata'
        return False, 'iptables-restore non trovato'
    rc, out, err = run(['iptables-restore', '--test', path])
    if rc != 0 and CONF['dry_run'] and re.search(r'Permission denied|Operation not permitted|netlink', err, re.I):
        return True, 'test saltato (privilegi insufficienti, dry-run)'
    return rc == 0, err.strip()


def ipt_apply(path):
    if CONF['dry_run']:
        with open(path) as f:
            txt = f.read()
        write_atomic(PATHS['fake_live.v4'], txt)
        return True, ''
    rc, out, err = run(['iptables-restore', path])
    return rc == 0, err.strip()


def ipset_apply(path):
    """Crea (idempotente) i set richiesti. I nomi derivano dal contenuto: un set esistente non viene mai modificato."""
    try:
        with open(path) as f:
            txt = f.read()
    except OSError:
        return True, ''
    if not txt.strip():
        return True, ''
    if not have_ipset():
        return (True, 'ipset assente (dry-run)') if CONF['dry_run'] else (False, "comando 'ipset' non trovato")
    rc, out, err = run(['ipset', 'restore', '-exist'], inp=txt)
    return rc == 0, err.strip()[:300]


def ipset_gc():
    """Elimina i set pf_* non piu' referenziati dalle iptables attive."""
    if not have_ipset():
        return
    rc, out, _ = run(['ipset', 'list', '-n'])
    if rc != 0:
        return
    names = [n for n in out.split() if n.startswith('pf_')]
    if not names:
        return
    try:
        used = set(re.findall(r'--match-set (\S+)', ipt_save()))
    except Exception:
        return
    for n in names:
        if n not in used:
            run(['ipset', 'destroy', n])


# ----------------------------------------------------------------------------
# hit count cumulativi (pacchetti, byte, ultimo hit; sopravvivono a commit e riavvii)
# ----------------------------------------------------------------------------

HLOCK = threading.Lock()
HSTATE = {"loaded": False, "since": "", "totals": {}, "raw": {}}


def _hload():
    if not HSTATE['loaded']:
        d = read_json(PATHS['hits.json'], {}) or {}
        HSTATE.update({"since": d.get('since') or datetime.now().isoformat(timespec='seconds'),
                       "totals": d.get('totals', {}), "raw": {}, "loaded": True})


def hits_sample():
    """Legge i contatori del kernel e li somma ai totali. I contatori kernel ripartono da 0 a ogni commit/riavvio."""
    with HLOCK:
        _hload()
        try:
            cur = engine.rule_hits(ipt_save())
        except Exception:
            return
        now = datetime.now().isoformat(timespec='seconds')
        changed = False
        for rid, h in cur.items():
            prev = HSTATE['raw'].get(rid, {'pkts': 0, 'bytes': 0})
            dp = h['pkts'] - prev['pkts'] if h['pkts'] >= prev['pkts'] else h['pkts']
            db = h['bytes'] - prev['bytes'] if h['bytes'] >= prev['bytes'] else h['bytes']
            if dp > 0:
                t = HSTATE['totals'].setdefault(rid, {'pkts': 0, 'bytes': 0, 'first': now, 'last': now})
                t['pkts'] += dp
                t['bytes'] += db
                t['last'] = now
                changed = True
            HSTATE['raw'][rid] = {'pkts': h['pkts'], 'bytes': h['bytes']}
        if changed:
            write_atomic(PATHS['hits.json'], json.dumps({"since": HSTATE['since'], "totals": HSTATE['totals']}))


def hits_get():
    hits_sample()
    with HLOCK:
        _hload()
        return {"hits": HSTATE['totals'], "since": HSTATE['since']}


def hits_reset():
    with HLOCK:
        _hload()
        HSTATE['totals'] = {}
        HSTATE['since'] = datetime.now().isoformat(timespec='seconds')
        write_atomic(PATHS['hits.json'], json.dumps({"since": HSTATE['since'], "totals": {}}))


def hits_cleanup(cfg):
    """Dopo un commit: scarta i totali di regole che non esistono piu'."""
    with HLOCK:
        _hload()
        ids = {r['id'] for r in cfg['rules']} | {r['id'] for r in cfg.get('nat_rules', [])} | {'default-intra', 'default-inter'}
        drop = [k for k in HSTATE['totals'] if k not in ids]
        for k in drop:
            HSTATE['totals'].pop(k, None)
        HSTATE['raw'] = {}      # i contatori kernel sono ripartiti da zero
        if drop:
            write_atomic(PATHS['hits.json'], json.dumps({"since": HSTATE['since'], "totals": HSTATE['totals']}))


def hits_loop():
    while True:
        time.sleep(10)
        try:
            hits_sample()
        except Exception:
            pass


# ----------------------------------------------------------------------------
# candidate / running / history
# ----------------------------------------------------------------------------

def load_candidate():
    c = read_json(PATHS['candidate.json'])
    if not c:
        run_ = read_json(PATHS['running.json'])
        c = {"rev": 1, "config": run_['config'] if run_ else engine.default_config()}
        write_atomic(PATHS['candidate.json'], json.dumps(c))
    engine.upgrade(c['config'])
    return c


def save_candidate(cfg, rev):
    write_atomic(PATHS['candidate.json'], json.dumps({"rev": rev, "config": cfg}, ensure_ascii=False))
    cluster.changed()


def load_running():
    r = read_json(PATHS['running.json'])
    if r:
        engine.upgrade(r['config'])
    return r


def normalize_section(cfg, section):
    """Completa campi mancanti e assegna gli id alle regole."""
    if section == 'rules':
        for r in cfg['rules']:
            if not isinstance(r, dict):
                raise ValueError("regola non valida")
            engine.resolve_inline(cfg, r, ('source', 'destination', 'service'))
            if not r.get('id'):
                r['id'] = 'r%d' % cfg['next_id']
                cfg['next_id'] += 1
            r.setdefault('type', 'universal')
            r.setdefault('tags', [])
            r.setdefault('disabled', False)
            r.setdefault('log', False)
            r.setdefault('description', '')
    elif section == 'nat_rules':
        for r in cfg['nat_rules']:
            if not isinstance(r, dict):
                raise ValueError("regola NAT non valida")
            engine.resolve_inline(cfg, r, ('source', 'destination', 'service'))
            if not r.get('id'):
                r['id'] = 'n%d' % cfg['next_id']
                cfg['next_id'] += 1
            r.setdefault('description', '')
            r.setdefault('disabled', False)
            r.setdefault('src_trans', {"type": "none"})
            r.setdefault('dst_trans', {"type": "none"})
    elif section == 'zones':
        for z in cfg['zones']:
            z.setdefault('type', 'layer3')
            z.setdefault('interfaces', [])
            z.setdefault('description', '')
            z['mgmt'] = {"ssh": bool((z.get('mgmt') or {}).get('ssh')), "gui": bool((z.get('mgmt') or {}).get('gui')),
                         "icmp": bool((z.get('mgmt') or {}).get('icmp')),
                         "sources": (z.get('mgmt') or {}).get('sources', [])}
    elif section == 'services':
        for s in cfg['services']:
            if not isinstance(s, dict):
                raise ValueError("servizio non valido")
            for k in ('dport', 'sport', 'icmp_type', 'proto', 'description'):
                v = s.get(k, '')
                s[k] = v.strip() if isinstance(v, str) else v
            if s.get('protocol') in ('tcp', 'udp'):      # forma canonica: 80,443,8000-8010
                for k in ('dport', 'sport'):
                    try:
                        s[k] = ','.join(x.replace(':', '-') for x in engine.parse_ports(s[k]))
                    except (ValueError, TypeError, AttributeError):
                        pass        # lo segnala validate()
            if isinstance(s.get('proto'), str):
                s['proto'] = s['proto'].lower()
    elif section == 'routes':
        for r in cfg['routes']:
            if not isinstance(r, dict):
                raise ValueError("rotta non valida")
            for k in ('name', 'destination', 'gateway', 'interface', 'description'):
                v = r.get(k, '')
                r[k] = v.strip() if isinstance(v, str) else ('' if v is None else str(v))
            m = r.get('metric', '')
            r['metric'] = str(m).strip() if isinstance(m, (str, int)) and not isinstance(m, bool) else ''
            d = engine.parse_route_dest(r['destination'])
            if d:
                r['destination'] = d
            r['disabled'] = bool(r.get('disabled'))
    elif section in ('addresses',):
        for a in cfg[section]:
            a.setdefault('description', '')
    elif section in ('address_groups', 'service_groups'):
        for g in cfg[section]:
            g.setdefault('description', '')
            g.setdefault('members', [])


SECTIONS = ('zones', 'addresses', 'address_groups', 'services', 'service_groups', 'rules', 'nat_rules', 'routes', 'settings')


def history_list(limit=200):
    out = []
    for fn in sorted(os.listdir(PATHS['history']), reverse=True)[:limit]:
        d = read_json(os.path.join(PATHS['history'], fn))
        if d:
            out.append({"id": fn[:-5], **d['meta']})
    return out


# ----------------------------------------------------------------------------
# commit / push
# ----------------------------------------------------------------------------

# ----------------------------------------------------------------------------
# rotte statiche
# ----------------------------------------------------------------------------

def routes_script():
    for d in (BASE, os.path.dirname(os.path.abspath(__file__))):
        p = os.path.join(d, 'pafw-routes')
        if os.path.exists(p):
            return p
    return os.path.join(BASE, 'pafw-routes')


def routes_apply_local(cfg):
    """Applica sul nodo locale le rotte della config (tocca solo quelle create da pafw). -> (ok, msg)"""
    lines = engine.route_lines(cfg)
    if CONF['dry_run']:
        with open(PATHS['fake.log'], 'a') as f:
            f.write("ROUTES %s\n" % ' | '.join(lines))
        return True, 'dry-run: rotte simulate'
    rc, out, err = run([routes_script(), 'apply'], inp='\n'.join(lines) + ('\n' if lines else ''), timeout=30,
                       env=dict(os.environ, PAFW_DATA=os.path.dirname(PATHS['running.json'])))
    return rc == 0, (err or out).strip()[:400]


def routes_push_peers(cfg):
    """Invia le rotte ai peer (stesso canale SSH forzato di pafw-apply). Al nodo di riserva non si invia nulla."""
    results = []
    payload = '\n'.join(engine.route_lines(cfg))
    payload += '\n' if payload else ''
    for p in cfg['settings'].get('peers', []):
        if p.get('disabled') or p.get('reserve'):
            continue
        if CONF['dry_run']:
            with open(PATHS['fake.log'], 'a') as f:
                f.write("PUSHROUTES %s@%s:%s %s\n" % (p.get('user', 'root'), p['host'], p.get('port', 22), payload.replace('\n', ' | ')))
            results.append({"peer": p['name'] + ' (rotte)', "ok": True, "msg": "dry-run: rotte simulate"})
            continue
        rc, out, err = run(ssh_cmd(p, peer_apply_path() + ' --routes'), inp=payload, timeout=45)
        results.append({"peer": p['name'] + ' (rotte)', "ok": rc == 0, "msg": (err or out).strip()[:300] or 'ok'})
        audit('system', 'push-routes', '%s rc=%s' % (p['name'], rc))
    return results


def routes_live():
    if CONF['dry_run'] and not shutil.which('ip'):
        return ''
    rc, out, err = run(['ip', '-4', 'route', 'show'])
    return out if rc == 0 else ''


def finalize(user, comment, cfg, text, sets_txt, push):
    """Promuove il candidate a running ."""
    now = datetime.now()
    prev_routes = ((read_json(PATHS['running.json']) or {}).get('config') or {}).get('routes') or []
    meta = {"time": now.isoformat(timespec='seconds'), "user": user, "comment": comment,
            "rules": len(cfg['rules']), "zones": len(cfg['zones'])}
    write_atomic(PATHS['running.json'], json.dumps({"config": cfg, "meta": meta}, ensure_ascii=False))
    write_atomic(PATHS['running.v4'], text)
    write_atomic(PATHS['running.ipset'], sets_txt)
    n = len(os.listdir(PATHS['history'])) + 1
    write_atomic(os.path.join(PATHS['history'], "%05d-%s.json" % (n, now.strftime('%Y%m%d-%H%M%S'))),
                 json.dumps({"meta": meta, "config": cfg}, ensure_ascii=False))
    ipset_gc()
    try:
        write_atomic(PATHS['applied.norm'], engine.normalize_save(ipt_save(tables_for(cfg))))
        hits_cleanup(cfg)
    except Exception:
        pass
    try:
        os.remove(PATHS['pending.json'])
    except OSError:
        pass
    audit(user, 'commit', comment)
    cluster.changed(commit=True)
    stage('sync')
    results = []
    if push and engine.cluster_of(cfg):
        return cluster.push_all()
    if push:
        results = push_peers(cfg, text, sets_txt)
        if cfg.get('routes') or prev_routes:
            results += routes_push_peers(cfg)
    return results


def peer_apply_path():
    return CONF.get('peer_apply') or os.path.join(BASE, 'pafw-apply')


def ssh_cmd(p, remote):
    return ['ssh', '-i', CONF['ssh_key'], '-p', str(p.get('port', 22)), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=6',
            '-o', 'StrictHostKeyChecking=accept-new', '-o', 'UserKnownHostsFile=' + KNOWN_HOSTS,
            '%s@%s' % (p.get('user', 'root'), p['host']), remote]


def push_peers(cfg, text, sets_txt):
    """Invia ipset + ruleset allo script pafw-apply dei peer (stdin). Sul peer la chiave puo' essere limitata
    con command=\"pafw-apply\" in authorized_keys: il master non ottiene una shell."""
    results = []
    payload = sets_txt + "@@RULES@@\n" + text
    for p in cfg['settings'].get('peers', []):
        if p.get('disabled'):
            continue
        if p.get('reserve'):
            results.append({"peer": p['name'], "ok": True, "msg": "nodo di riserva: nessuna regola inviata (per scelta)"})
            continue
        if CONF['dry_run']:
            with open(PATHS['fake.log'], 'a') as f:
                f.write("PUSH %s@%s:%s\n" % (p.get('user', 'root'), p['host'], p.get('port', 22)))
            results.append({"peer": p['name'], "ok": True, "msg": "dry-run: push simulato"})
            continue
        rc, out, err = run(ssh_cmd(p, peer_apply_path()), inp=payload, timeout=45)
        results.append({"peer": p['name'], "ok": rc == 0, "msg": (err or out).strip()[:300] or 'ok'})
        audit('system', 'push', '%s rc=%s' % (p['name'], rc))
    return results


# stato del commit in corso (finestra "Commit Status") ed elenco Tasks
STAGE = {"id": 0, "running": False, "steps": [], "result": None}
COMMIT_STEPS = [('validate', 'Validazione configurazione'), ('build', 'Generazione ruleset'), ('test', 'Verifica (iptables-restore --test)'),
                ('apply', 'Applicazione regole'), ('routes', 'Applicazione rotte'), ('sync', 'Sincronizzazione sugli altri nodi')]
TASK_LOCK = threading.Lock()
COMMIT_LOCK = threading.Lock()


def stage(key, state='running'):
    """Segna la fase del commit: quelle prima sono concluse."""
    keys = [s['k'] for s in STAGE['steps']]
    if key not in keys:
        return
    i = keys.index(key)
    for n, s in enumerate(STAGE['steps']):
        if n < i and s['state'] in ('pending', 'running'):
            s['state'] = 'ok'
    STAGE['steps'][i]['state'] = state


def task_path():
    return os.path.join(os.path.dirname(PATHS['users.json']), 'tasks.json')


def task_add(kind, user, result, detail='', tid=None):
    """Aggiunge o aggiorna (stesso id) una voce dell'elenco Tasks."""
    with TASK_LOCK:
        rows = read_json(task_path(), [])
        tid = tid or secrets.token_hex(6)
        row = next((r for r in rows if r.get('id') == tid), None)
        if not row:
            row = {"id": tid, "time": datetime.now().isoformat(timespec='seconds'), "type": kind, "user": user}
            rows.append(row)
        row.update(result=result, detail=str(detail)[:600])
        write_atomic(task_path(), json.dumps(rows[-200:], ensure_ascii=False))
    return tid


def do_commit(user, comment, push, client_ip=''):
    if not COMMIT_LOCK.acquire(blocking=False):
        return 409, {"error": "C'e' gia' un commit in corso"}
    STAGE.update(id=STAGE['id'] + 1, running=True, result=None, steps=[{"k": k, "label": l, "state": "pending"} for k, l in COMMIT_STEPS])
    code, res = 500, {"error": "errore interno"}
    try:
        stage('validate')
        code, res = _do_commit(user, comment, push, client_ip)
        return code, res
    finally:
        failed = code != 200
        for st in STAGE['steps']:
            if st['state'] == 'running':
                st['state'] = 'fail' if failed else 'ok'
            elif st['state'] == 'pending':
                st['state'] = 'skip'
        bad_peers = [p for p in res.get('push', []) if not p.get('ok')]
        if bad_peers:
            STAGE['steps'][-1]['state'] = 'fail'
        STAGE.update(running=False, result='error' if failed else ('warning' if bad_peers else 'ok'))
        detail = comment
        if failed:
            detail = '; '.join([res.get('error', '')] + res.get('errors', []))
        elif bad_peers:
            detail = 'peer non allineati: ' + ', '.join(p['peer'] for p in bad_peers)
        task_add('Commit', user, STAGE['result'], detail)
        COMMIT_LOCK.release()


def _do_commit(user, comment, push, client_ip=''):
    with LOCK:
        cand = load_candidate()['config']
        errors, warns = engine.check_commit(cand, env())
        if not errors and client_ip and not engine.gui_allows(cand, client_ip):
            errors = ["ANTI-LOCKOUT: il tuo IP (%s) non e' tra quelli che possono usare la GUI: aggiungilo in Device > Management" % client_ip]
        if errors:
            return 400, {"error": "Validazione fallita", "errors": errors, "warnings": warns}
        stage('build')
        text, sets = engine.build(cand, env())
        sets_txt = engine.sets_text(sets)
        write_atomic(PATHS['candidate.v4'], text)
        write_atomic(PATHS['candidate.ipset'], sets_txt)
        stage('test')
        ok, msg = ipset_apply(PATHS['candidate.ipset'])
        if not ok:
            ipset_gc()
            return 500, {"error": "ipset restore fallito", "errors": [msg]}
        ok, msg = ipt_test(PATHS['candidate.v4'])
        if not ok:
            ipset_gc()
            return 400, {"error": "iptables-restore --test ha rifiutato il ruleset", "errors": [msg]}
        hits_sample()
        try:
            write_atomic(PATHS['previous.v4'], ipt_save(tables_for(cand)))
        except Exception as e:
            ipset_gc()
            return 500, {"error": "Impossibile salvare lo stato attuale: %s" % e}
        stage('apply')
        ok, msg = ipt_apply(PATHS['candidate.v4'])
        if not ok:
            ipt_apply(PATHS['previous.v4'])
            ipset_gc()
            return 500, {"error": "Applicazione fallita (ripristinato lo stato precedente)", "errors": [msg]}
        stage('routes')
        rok, rmsg = routes_apply_local(cand)
        if not rok:
            ipt_apply(PATHS['previous.v4'])
            routes_apply_local((read_json(PATHS['running.json']) or {}).get('config') or {})
            ipset_gc()
            return 500, {"error": "Applicazione delle rotte fallita (ripristinato lo stato precedente)", "errors": [rmsg]}
        res = finalize(user, comment, cand, text, sets_txt, push)
        return 200, {"status": "committed", "push": res, "warnings": warns}


def recover_pending():
    """Aggiornamento da una versione con safe-mode: un commit mai confermato viene ripristinato."""
    if not read_json(PATHS['pending.json']):
        return
    if os.path.exists(PATHS['previous.v4']):
        ipt_apply(PATHS['previous.v4'])
        routes_apply_local((read_json(PATHS['running.json']) or {}).get('config') or {})
    audit('system', 'commit-reverted', 'commit non confermato trovato dopo l\'aggiornamento')
    try:
        os.remove(PATHS['pending.json'])
    except OSError:
        pass


# ----------------------------------------------------------------------------
# informazioni di sistema, log, interfacce
# ----------------------------------------------------------------------------

def read_file(p, default=''):
    try:
        with open(p) as f:
            return f.read().strip()
    except OSError:
        return default


_CPU = {'t': 0.0, 'idle': 0, 'total': 0}


def _cpu_stat():
    try:
        v = [int(x) for x in read_file('/proc/stat', 'cpu 0').splitlines()[0].split()[1:]]
    except Exception:
        return 0, 0
    return v[3] + (v[4] if len(v) > 4 else 0), sum(v[:8])   # idle+iowait, totale (senza guest, gia' inclusi in user)


def cpu_percent():
    """Uso CPU %: variazione di /proc/stat rispetto alla chiamata precedente (se vecchia o assente, campiona 0,3 s)."""
    now = time.time()
    if now - _CPU['t'] > 30 or not _CPU['total']:
        i0, t0 = _cpu_stat(); time.sleep(0.3)
    else:
        i0, t0 = _CPU['idle'], _CPU['total']
    i1, t1 = _cpu_stat()
    _CPU.update(t=now, idle=i1, total=t1)
    dt = t1 - t0
    return round(100.0 * (1 - (i1 - i0) / dt), 1) if dt > 0 else 0.0


def system_info():
    mem = {}
    for ln in read_file('/proc/meminfo').splitlines():
        k, _, v = ln.partition(':')
        mem[k] = int(v.strip().split()[0]) if v.strip() else 0
    rc, out, _ = run(['iptables', '-V'])
    warnings = []
    if read_file('/proc/sys/net/ipv4/ip_forward', '1') != '1':
        warnings.append("net.ipv4.ip_forward = 0: il forwarding tra zone non funzionera'")
    rc2, o2, _ = run(['systemctl', 'is-active', 'firewalld'])
    if o2.strip() == 'active':
        warnings.append("firewalld e' ATTIVO: entra in conflitto con pafw, va disabilitato")
    if os.getuid() == 0:
        warnings.append("Il servizio gira come root: reinstalla con l'installer v0.2 (utente dedicato + sola capability CAP_NET_ADMIN)")
    if not have_ipset():
        warnings.append("ipset non installato (dnf install ipset): serve se 'Usa ipset' e' attivo")
    up = float(read_file('/proc/uptime', '0 0').split()[0] or 0)
    cfg = load_candidate()['config']
    return {
        "hostname": cfg['settings'].get('hostname') or socket.gethostname(),
        "kernel": os.uname().release, "iptables": out.strip() if rc == 0 else 'n/d',
        "version": engine.VERSION, "uptime": int(up),
        "load": os.getloadavg() if hasattr(os, 'getloadavg') else [0, 0, 0],
        "conntrack": int(read_file('/proc/sys/net/netfilter/nf_conntrack_count', '0') or 0),
        "conntrack_max": int(read_file('/proc/sys/net/netfilter/nf_conntrack_max', '0') or 0),
        "cpu_percent": cpu_percent(), "cpu_cores": os.cpu_count() or 1,
        "mem_total_mb": mem.get('MemTotal', 0) // 1024, "mem_avail_mb": mem.get('MemAvailable', 0) // 1024,
        "dry_run": CONF['dry_run'], "warnings": warnings, "ipset": have_ipset(),
        "run_as": "%s (uid %d)" % (pwd.getpwuid(os.getuid()).pw_name, os.getuid()),
        "peers": [p['name'] for p in cfg['settings'].get('peers', [])],
    }


def interfaces():
    rc, out, _ = run(['ip', '-j', 'addr'])
    res = []
    if rc == 0:
        try:
            for i in json.loads(out):
                if i['ifname'] == 'lo':
                    continue
                res.append({"name": i['ifname'], "state": i.get('operstate', '?').lower(), "mac": i.get('address', ''),
                            "mtu": i.get('mtu', 0),
                            "addrs": ["%s/%s" % (a['local'], a['prefixlen']) for a in i.get('addr_info', [])
                                      if a.get('family') == 'inet']})
        except (ValueError, KeyError):
            pass
    if not res:
        try:
            res = [{"name": n, "state": "?", "mac": "", "mtu": 0, "addrs": []} for n in sorted(os.listdir('/sys/class/net')) if n != 'lo']
        except OSError:
            pass
    zmap = {}
    for z in load_candidate()['config']['zones']:
        for itf in z.get('interfaces', []):
            zmap[itf] = z['name']
    for i in res:
        i['zone'] = zmap.get(i['name'], '')
    return res


def log_dir():
    return CONF.get('log_dir') or (os.path.join(CONF['data_dir'], 'logs') if CONF['dry_run'] else '/var/log/pafw')


def log_ram_dir():
    return CONF.get('log_ram') or (os.path.join(CONF['data_dir'], 'logs-ram') if CONF['dry_run'] else '/run/pafw-logd')


def log_on_disk():
    """Impostazione attiva (dall'ultimo commit): True = storico su disco, False = solo gli ultimi eventi in memoria."""
    return read_json(PATHS['running.json'], {}).get('config', {}).get('settings', {}).get('log_store', True) is not False


def log_store_info():
    d = log_dir()
    info = logstore.info(d)
    info['disk'] = log_on_disk()
    if not info['disk']:
        info.update(logstore.recent_info(log_ram_dir()))
    return info


def old_log_rules():
    """True se le regole attive sono ancora quelle vecchie (-j LOG): serve un Commit per la nuova registrazione."""
    rc, out, _ = run(['iptables-save', '-t', 'filter'], timeout=20)
    return rc == 0 and '--log-prefix "PAFW ' in out


# vista bloccata del Monitor: gli ultimi 15 minuti al momento del clic
SNAPS, SNAPS_LOCK = {}, threading.Lock()
SNAP_IDLE, SNAP_MAX, SNAP_MB = 3600, 4, 600


def _snap_drop(sid):
    s = SNAPS.pop(sid, None)
    if s and s['con'] is not None:
        with s['lock']:
            s['con'].close()


def snap_create():
    now = time.time()
    fmt = lambda t: time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))
    with SNAPS_LOCK:
        for sid in [k for k, v in SNAPS.items() if now - v['used'] > SNAP_IDLE]:
            _snap_drop(sid)
        con, size = (None, 0) if log_on_disk() else logstore.snapshot_copy(log_ram_dir())
        if not log_on_disk() and con is None:
            return 409, {"error": "Non ci sono ancora eventi da bloccare."}
        while SNAPS and (len(SNAPS) >= SNAP_MAX or sum(v['bytes'] for v in SNAPS.values()) + size > SNAP_MB * 1048576):
            _snap_drop(min(SNAPS, key=lambda k: SNAPS[k]['used']))
        sid = secrets.token_hex(8)
        SNAPS[sid] = {"from": fmt(now - logstore.RECENT_SECONDS), "to": fmt(now), "con": con, "bytes": size,
                      "used": now, "lock": threading.Lock()}
    return 200, {"id": sid, "from": SNAPS[sid]['from'], "to": SNAPS[sid]['to']}


def snap_search(sid, flt='', offset=0, limit=100):
    s = SNAPS.get(sid)
    if not s or time.time() - s['used'] > SNAP_IDLE:
        return 404, {"error": "La vista bloccata non c'e' piu' (scade dopo 1 ora senza uso o al riavvio del servizio)."}
    s['used'] = t0 = time.time()
    if s['con'] is None:          # salvataggio su disco: bastano gli orari
        res = logstore.search(log_dir(), flt, s['from'], s['to'], offset, limit)
    else:
        with s['lock']:
            res = logstore.search(log_dir(), flt, s['from'], s['to'], offset, limit, con=s['con'])
    res.update(seconds=round(time.time() - t0, 2), store=log_store_info(), old_rules=False, snap={"from": s['from'], "to": s['to']})
    return 200, res


def traffic_search(flt='', start='', end='', offset=0, limit=100):
    """Ricerca nello storico su disco (un database per ora, vedi logstore)."""
    d, t0 = log_dir(), time.time()
    res = logstore.search(d, flt, start, end, offset, limit, ram_dir=None if log_on_disk() else log_ram_dir())
    res['seconds'] = round(time.time() - t0, 2)
    res['store'] = log_store_info()
    res['old_rules'] = not offset and old_log_rules()
    return res


cluster.bind(sys.modules[__name__])


# ----------------------------------------------------------------------------
# utenti / sessioni
# ----------------------------------------------------------------------------

# ----------------------------------------------------------------------------
# switch HA: passaggi con esito e passaggio della sessione al nodo diventato attivo
# ----------------------------------------------------------------------------

SWITCH = {}


def _switch_files():
    return (os.path.join(CONF.get('haswitch_run', '/run/pafw-haswitch'), 'status.json'),
            os.path.join(os.path.dirname(PATHS['users.json']), 'haswitch.request'))


def switch_view():
    v = {k: SWITCH[k] for k in ('id', 'state', 'result', 'reason', 'steps', 'output', 'target', 'target_name', 'moved') if k in SWITCH}
    return {"switch": v, "queued": os.path.exists(_switch_files()[1])}


def switch_start(sess, b, local):
    cl = cluster.config()
    if not cl or not cluster.me(cl):
        return 400, {"error": "cluster non configurato"}
    if local in cl.get('vips', []):
        return 409, {"error": "Lo switch si lancia dalla GUI aperta con l'IP del nodo, non con il VIP."}
    if not cluster.holds_vip(cl):
        return 409, {"error": "Lo switch si lancia dal nodo attivo (quello che ha il VIP)."}
    status_file, request_file = _switch_files()
    if os.path.exists(request_file) or (SWITCH.get('state') == 'running' and time.time() - SWITCH.get('started', 0) < 220):
        return 409, {"error": "Uno switch e' gia' in corso."}
    ov = cluster.overview(fresh=True)
    others = [n for n in ov['nodes'] if not n['me'] and n['role'] != 'spare']
    if not any(n['color'] == 'green' for n in others) and b.get('force') is not True:
        return 409, {"error": "Il peer non e' sincronizzato o non risponde: passando li' il traffico potresti perdere modifiche.",
                     "need_force": True}
    rid = secrets.token_hex(8)
    SWITCH.clear()
    SWITCH.update(id=rid, state='running', started=time.time(), user=sess['user'], helper={}, after=[], output='')
    _switch_compose()
    write_atomic(request_file, rid)
    audit(sess['user'], 'ha-switch', 'richiesto switch HA (suspend local device)%s' % (' forzato' if b.get('force') else ''))
    task_add('HA switch', sess['user'], 'running', 'da ' + cluster.node_name(), rid)
    threading.Thread(target=_switch_follow, args=(rid, status_file), daemon=True).start()
    return 200, {"id": rid}


def _switch_compose():
    me_ = cluster.node_name()
    base = SWITCH['helper'].get('steps') or [{"k": k, "label": l, "state": "pending"} for k, l in (
        ('check', 'Controlli preliminari (script e permessi)'), ('standby', 'Stand-by del nodo %s' % me_),
        ('release', 'Rilascio del VIP da %s' % me_), ('unstandby', 'Riattivazione del nodo %s' % me_))]
    after = SWITCH['after'] or [{"k": "vip", "label": "VIP attivo sul nuovo nodo", "state": "pending"},
                                {"k": "sync", "label": "Configurazione del nuovo nodo sincronizzata", "state": "pending"}]
    SWITCH['steps'] = base + after + [{"k": "session", "label": "Accesso alla GUI del nuovo nodo (quando premi il pulsante)", "state": "pending"}]


def _switch_end(rid, result, reason=''):
    SWITCH.update(state='done', result=result, reason=reason)
    detail = ('nodo attivo: ' + SWITCH.get('target_name', '')) if result == 'ok' else reason
    task_add('HA switch', SWITCH['user'], 'ok' if result == 'ok' else 'error', detail, rid)
    audit(SWITCH['user'], 'ha-switch-esito', '%s %s' % (result, detail))


def _switch_follow(rid, status_file):
    """Segue l'helper (root), poi verifica quale nodo ha il VIP e se e' allineato."""
    t0 = time.time()
    try:
        while True:
            st = read_json(status_file, {})
            if st.get('id') == rid:
                SWITCH['helper'] = st
                SWITCH['output'] = st.get('output', '')
                _switch_compose()
                if st.get('state') == 'done':
                    break
            elif time.time() - t0 > 15:
                SWITCH['helper'] = {"steps": [{"k": "check", "label": "Avvio del servizio di switch", "state": "fail",
                                               "detail": "sul nodo controlla: systemctl status pafw-haswitch.path"}]}
                _switch_compose()
                try:
                    os.unlink(_switch_files()[1])      # non deve partire piu' tardi, a sorpresa
                except OSError:
                    pass
                return _switch_end(rid, 'error', 'il servizio di switch non ha risposto')
            if time.time() - t0 > 230:
                return _switch_end(rid, 'error', 'nessun esito dallo script: controlla lo stato del cluster')
            time.sleep(0.4)
        if st.get('result') != 'executed':
            reason = st.get('reason', '')
            if st.get('released'):       # il traffico si e' comunque spostato: va detto
                ov = cluster.overview(fresh=True)
                t = next((n for n in ov['nodes'] if n['holds_vip']), None)
                if t and not t['me']:
                    SWITCH.update(target=t['name'], target_name=t['name'], moved=True)
                    reason += '. ATTENZIONE: il VIP e\' comunque passato su ' + t['name']
            return _switch_end(rid, st.get('result') or 'error', reason)

        vip = {"k": "vip", "label": "VIP attivo sul nuovo nodo", "state": "running"}
        sync = {"k": "sync", "label": "Configurazione del nuovo nodo sincronizzata", "state": "pending"}
        SWITCH['after'] = [vip, sync]
        _switch_compose()
        target = None
        for _ in range(30):
            ov = cluster.overview(fresh=True)
            target = next((n for n in ov['nodes'] if n['holds_vip']), None)
            if target and not target['me']:
                break
            time.sleep(1)
        if not target or target['me']:
            vip.update(state='fail', detail='il VIP e\' rimasto (o tornato) su questo nodo' if target else 'nessun nodo ha il VIP')
            _switch_compose()
            return _switch_end(rid, 'error', vip['detail'])
        SWITCH.update(target=target['name'], target_name=target['name'])
        if target['role'] == 'spare':
            vip.update(state='fail', detail='il VIP e\' su %s (riserva): il traffico passa SENZA regole' % target['name'])
            _switch_compose()
            return _switch_end(rid, 'error', vip['detail'])
        vip.update(state='ok', label='VIP attivo su ' + target['name'])
        sync['state'] = 'running'
        _switch_compose()
        for _ in range(20):
            ov = cluster.overview(fresh=True)
            n = next((x for x in ov['nodes'] if x['name'] == target['name']), {})
            if n.get('color') == 'green':
                break
            time.sleep(1)
        ok = n.get('color') == 'green'
        sync.update(state='ok' if ok else 'fail', detail='' if ok else 'il nodo non risulta sincronizzato: controlla High Availability')
        _switch_compose()
        _switch_end(rid, 'ok' if ok else 'error', sync['detail'])
    except Exception as e:
        traceback.print_exc()
        _switch_end(rid, 'error', str(e))


def switch_handoff(sess, b, local):
    """Token monouso sul nuovo nodo attivo (via SSH sull'heartbeat): la GUI ci si sposta senza nuovo login."""
    if SWITCH.get('id') != b.get('id') or SWITCH.get('user') != sess['user'] or SWITCH.get('result') != 'ok' or SWITCH.get('used'):
        return 409, {"error": "Nessuno switch concluso da cui trasferire l'accesso"}
    cl = cluster.config()
    node = next((n for n in cl['nodes'] if n['name'] == SWITCH['target']), None)
    status = cluster.probe(node, cl) if node else {}
    ip_ = cluster.peer_gui_ip(status, local, cl)
    step = SWITCH['steps'][-1]
    if not ip_:
        step.update(state='fail', detail='il nodo non ha un indirizzo sulla rete da cui sei collegato')
        return 409, {"error": step['detail'], "steps": SWITCH['steps']}
    token = secrets.token_urlsafe(32)
    task = next((r for r in read_json(task_path(), []) if r.get('id') == SWITCH['id']), None)
    payload = {"hash": hashlib.sha256(token.encode()).hexdigest(), "user": sess['user'], "role": sess['role_real'],
               "source": sess.get('source', 'local'), "ttl": 60, "from": cluster.node_name(), "task": task}
    rc, out, err = cluster.call(node, ['--sso-put'], inp=json.dumps(payload))
    if rc != 0:
        step.update(state='fail', detail=(err or out).strip()[:200] or 'errore SSH')
        return 502, {"error": "Trasferimento dell'accesso fallito: " + step['detail'], "steps": SWITCH['steps']}
    SWITCH['used'] = True
    step.update(state='ok')
    audit(sess['user'], 'sso-handoff', 'verso ' + node['name'])
    url = '%s://%s:%d/#sso=%s' % ('https' if CONF.get('tls_active') else 'http', ip_, CONF['port'], token)
    return 200, {"url": url, "steps": SWITCH['steps'], "node": node['name']}

def load_users():
    return read_json(PATHS['users.json'], {})


def hash_pw(pw, salt=None, iters=240000):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), iters).hex()
    return {"salt": salt, "iters": iters, "hash": h}


def kill_sessions(name, keep=None):
    for k in [k for k, v in SESSIONS.items() if v['user'] == name and v.get('source') == 'local' and k != keep]:
        SESSIONS.pop(k, None)


def set_user(name, pw, role):
    with LOCK:
        u = load_users()
        old = u.get(name, {})
        u[name] = {**hash_pw(pw), "role": role or old.get('role', 'readonly')}
        write_atomic(PATHS['users.json'], json.dumps(u))
        cluster.changed()


def load_auth():
    d = dict(ldapauth.DEFAULTS)
    d.update(read_json(PATHS['auth.json'], {}))
    return d


def check_login(name, pw):
    """-> (ruolo, sorgente) oppure None. Gli utenti locali hanno la precedenza (break-glass se AD e' giu')."""
    u = load_users().get(name)
    if u:
        h = hash_pw(pw, u['salt'], u['iters'])['hash']
        return (u['role'], 'local') if hmac.compare_digest(h, u['hash']) else None
    a = load_auth()
    if a.get('enabled'):
        try:
            role = ldapauth.authenticate(a, name, pw)
        except ldapauth.LDAPError as e:
            audit('system', 'ldap-error', str(e)[:200])
            return None
        return (role, 'ad') if role else None
    hash_pw(pw)  # tempo costante
    return None


def pw_ok(pw):
    return isinstance(pw, str) and len(pw) >= 10


# ----------------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------------

STATIC = {'/': ('index.html', 'text/html; charset=utf-8'), '/static/app.js': ('app.js', 'application/javascript'),
          '/static/style.css': ('style.css', 'text/css'), '/static/favicon.svg': ('favicon.svg', 'image/svg+xml')}


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def setup(self):
        # handshake TLS nel thread della connessione (non nel loop di accept): un client che si
        # connette e tace non deve bloccare gli altri
        if isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(10)
            self.request.do_handshake()
        super().setup()

    server_version = 'pafw'
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *a):
        pass

    # --- helpers
    def send_json(self, code, obj, cookie=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.sec_headers()
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(body)

    def sec_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-PAFW-Version', engine.VERSION)
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        if CONF.get('tls_active'):
            self.send_header('Strict-Transport-Security', 'max-age=31536000')

    def client_ip(self):
        return self.client_address[0]

    def session(self):
        c = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
        if 'pafw_sid' not in c:
            return None
        tok = c['pafw_sid'].value
        s = SESSIONS.get(tok)
        if not s:
            return None
        if time.time() - s['last'] > CONF['session_minutes'] * 60:
            SESSIONS.pop(tok, None)
            return None
        s['last'] = time.time()
        s['token'] = tok
        return s

    def body_json(self, limit=4_000_000):
        if self.headers.get('Transfer-Encoding'):
            self.close_connection = True
            raise ValueError("Transfer-Encoding non supportato")
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            self.close_connection = True
            raise ValueError("Content-Length non valido")
        if n < 0 or n > limit:
            self.close_connection = True
            raise ValueError("body troppo grande o non valido")
        raw = self.rfile.read(n) if n else b''
        d = json.loads(raw.decode() or '{}')
        if not isinstance(d, dict):
            raise ValueError("il body deve essere un oggetto JSON")
        return d

    # --- dispatch
    def do_GET(self):
        self.handle_req('GET')

    def do_POST(self):
        self.handle_req('POST')

    def do_PUT(self):
        self.handle_req('PUT')

    def do_DELETE(self):
        self.handle_req('DELETE')

    def local_ip(self):
        ip = self.connection.getsockname()[0]
        return ip[7:] if ip.startswith('::ffff:') else ip

    def vip_blocked(self):
        """Device > Management: GUI raggiungibile dal VIP solo se spuntato (vale la configurazione attiva)."""
        r = load_running()
        if not r:
            return False
        cl = engine.cluster_of(r['config'])
        return bool(cl) and not r['config']['settings'].get('gui_on_vip') and self.local_ip() in cl.get('vips', [])

    def handle_req(self, method):
        t0 = time.time()
        try:
            return self.serve_req(method)
        finally:
            took = time.time() - t0
            if took > 1.0:         # per capire sul nodo vero quali pagine sono lente: journalctl -u pafw | grep LENTO
                print('LENTO %s %s %.1fs' % (method, urlparse(self.path).path, took), file=sys.stderr, flush=True)

    def serve_req(self, method):
        try:
            u = urlparse(self.path)
            path, q = u.path, parse_qs(u.query)
            if self.vip_blocked():
                self.close_connection = True
                data = ("<!DOCTYPE html><meta charset=utf-8><title>FWLNX Manager</title><p style='font:14px Arial;margin:40px'>"
                        "La GUI non e' raggiungibile dal VIP. Apri l'indirizzo IP del nodo.</p>").encode()
                self.send_response(403)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.sec_headers()
                self.end_headers()
                self.wfile.write(data)
                return
            if method == 'GET' and path in STATIC:
                return self.serve_static(*STATIC[path])
            if not path.startswith('/api/'):
                return self.send_json(404, {"error": "not found"})
            if method != 'GET' and self.headers.get('X-PAFW') != '1':
                return self.send_json(403, {"error": "header X-PAFW mancante"})
            if path == '/api/login' and method == 'POST':
                return self.api_login(self.body_json(limit=4096))
            if path == '/api/login/sso' and method == 'POST':
                return self.api_sso(self.body_json(limit=4096))
            s = self.session()
            if not s:
                self.close_connection = True   # non leggiamo il body di chi non e' autenticato
                return self.send_json(401, {"error": "non autenticato"})
            if method != 'GET' and s['role'] != 'admin' and not (path in ('/api/logout', '/api/logs/snapshot') or path.endswith('/password')):
                self.close_connection = True
                return self.send_json(403, {"error": "ruolo readonly"})
            s['role_real'] = s['role']
            if method != 'GET' and path not in ('/api/logout', '/api/logs/snapshot', '/api/cluster/switch/handoff', '/api/cluster/sync', '/api/peers/test', '/api/auth/test', '/api/import/legacy'):
                ok_w, why = cluster.writable()
                if not ok_w:
                    self.close_connection = True
                    return self.send_json(409, {"error": "Nodo in sola lettura: %s" % why})
            body = self.body_json() if method in ('POST', 'PUT', 'DELETE') else {}
            code, obj = self.route(method, path, q, body, s)
            self.send_json(code, obj)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            self.send_json(400, {"error": "richiesta non valida: %s" % str(e)[:200]})
        except Exception:
            traceback.print_exc()
            self.send_json(500, {"error": "errore interno (vedi journalctl -u pafw)"})

    def serve_static(self, fn, ctype):
        with open(os.path.join(APP_DIR, 'ui', fn), 'rb') as f:
            data = f.read()
        if fn == 'app.js':      # la pagina sa con quale versione e' stata caricata
            data = data.replace(b'__PAFW_BUILD__', engine.VERSION.encode())
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-cache')
        self.sec_headers()
        self.end_headers()
        self.wfile.write(data)

    def api_login(self, b):
        ip = self.client_ip()
        f = FAILS.get(ip, {"n": 0, "until": 0})
        if f['until'] > time.time():
            return self.send_json(429, {"error": "troppi tentativi, riprova tra qualche minuto"})
        name, pw = b.get('user', ''), b.get('password', '')
        if not isinstance(name, str) or not isinstance(pw, str) or not (1 <= len(name) <= 64) or len(pw) > 256:
            return self.send_json(400, {"error": "credenziali non valide"})
        if len(FAILS) > 5000:
            FAILS.clear()
        res = check_login(name, pw)
        if not res:
            f['n'] += 1
            if f['n'] >= 5:
                f.update({"n": 0, "until": time.time() + 300})
            FAILS[ip] = f
            audit(name[:40], 'login-failed', '', ip)
            time.sleep(1)
            return self.send_json(401, {"error": "credenziali errate"})
        FAILS.pop(ip, None)
        role, source = res
        self.open_session(name, role, source, ip, 'login')

    def api_sso(self, b):
        ip = self.client_ip()
        token = b.get('token', '')
        entry = cluster.sso_take(token) if isinstance(token, str) and 20 <= len(token) <= 100 else None
        if entry and entry['source'] == 'local':
            u = load_users().get(entry['user'])
            if not u or u.get('role') != entry['role']:
                entry = None
        if not entry:
            audit('-', 'sso-failed', '', ip)
            time.sleep(1)
            return self.send_json(401, {"error": "accesso automatico non valido o scaduto: inserisci utente e password"})
        self.open_session(entry['user'], entry['role'], entry['source'], ip, 'login-sso')

    def open_session(self, name, role, source, ip, action):
        tok = secrets.token_urlsafe(32)
        now = time.time()
        for k in [k for k, v in SESSIONS.items() if now - v['last'] > CONF['session_minutes'] * 60]:
            SESSIONS.pop(k, None)
        SESSIONS[tok] = {"user": name, "role": role, "source": source, "last": now, "ip": ip}
        audit(name, action, source, ip)
        ck = 'pafw_sid=%s; Path=/; HttpOnly; SameSite=Strict%s' % (tok, '; Secure' if CONF.get('tls_active') else '')
        self.send_json(200, {"user": name, "role": role, "source": source}, cookie=ck)

    # --- API
    def route(self, method, path, q, b, s):
        user, ip = s['user'], self.client_ip()
        admin = s['role'] == 'admin'

        if path == '/api/logout':
            SESSIONS.pop(s['token'], None)
            return 200, {"ok": True}
        if path == '/api/session':
            return 200, {"user": user, "role": s['role'], "source": s.get('source', 'local'), "version": engine.VERSION, "dry_run": CONF['dry_run'],
                         "hostname": socket.gethostname()}

        if path == '/api/config' and method == 'GET':
            c = load_candidate()
            return 200, {"rev": c['rev'], "config": c['config']}

        m = re.fullmatch(r'/api/config/(\w+)', path)
        if m and method == 'PUT':
            sec = m.group(1)
            if sec not in SECTIONS:
                return 404, {"error": "sezione sconosciuta"}
            with LOCK:
                c = load_candidate()
                if int(b.get('rev', -1)) != c['rev']:
                    return 409, {"error": "La configurazione e' cambiata (un altro admin?). Ricarica la pagina."}
                cfg = json.loads(json.dumps(c['config']))
                data = b.get('data')
                if sec == 'settings':
                    if not isinstance(data, dict):
                        return 400, {"error": "settings deve essere un oggetto"}
                    data = {**engine.default_config()['settings'], **data}
                    if engine.cluster_of(c['config']) and not (isinstance(data.get('cluster'), dict) and data['cluster'].get('nodes')):
                        data['cluster'] = c['config']['settings']['cluster']
                elif not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
                    return 400, {"error": "%s deve essere una lista di oggetti" % sec}
                cfg[sec] = data
                try:
                    normalize_section(cfg, sec)
                except ValueError as e:
                    return 400, {"error": str(e)}
                errs, warns = engine.validate(cfg)
                if errs:
                    return 400, {"error": "Validazione fallita", "errors": errs}
                save_candidate(cfg, c['rev'] + 1)
                audit(user, 'edit-' + sec, '', ip)
                return 200, {"rev": c['rev'] + 1, "config": cfg, "warnings": warns}

        if path == '/api/rename' and method == 'POST':
            with LOCK:
                c = load_candidate()
                if int(b.get('rev', -1)) != c['rev']:
                    return 409, {"error": "La configurazione e' cambiata (un altro admin?). Ricarica la pagina."}
                cfg = json.loads(json.dumps(c['config']))
                try:
                    n = engine.rename_object(cfg, str(b.get('kind', '')), str(b.get('old', '')), str(b.get('new', '')))
                except ValueError as e:
                    return 400, {"error": str(e)}
                errs, warns = engine.validate(cfg)
                if errs:
                    return 400, {"error": "Validazione fallita", "errors": errs}
                save_candidate(cfg, c['rev'] + 1)
                audit(user, 'rename', '%s: %s -> %s (%d riferimenti)' % (b.get('kind'), b.get('old'), b.get('new'), n), ip)
                return 200, {"rev": c['rev'] + 1, "config": cfg, "updated_refs": n}

        if path == '/api/export' and method == 'GET':
            which = (q.get('which') or ['candidate'])[0]
            r = load_running() if which == 'running' else load_candidate()
            if not r:
                return 404, {"error": "nessuna configurazione committata"}
            return 200, {"format": "pafw-config", "pafw_version": engine.VERSION,
                         "exported": datetime.now().isoformat(timespec='seconds'), "host": socket.gethostname(),
                         "which": which, "config": r['config']}

        if path == '/api/import-config' and method == 'POST':
            d = b.get('data') or {}
            cfg = d.get('config') if isinstance(d, dict) and 'config' in d else d
            if not isinstance(cfg, dict) or 'rules' not in cfg or 'zones' not in cfg:
                return 400, {"error": "File non valido: non sembra una configurazione pafw"}
            with LOCK:
                c = load_candidate()
                if int(b.get('rev', -1)) != c['rev']:
                    return 409, {"error": "La configurazione e' cambiata (un altro admin?). Ricarica la pagina."}
                base = engine.default_config()
                for k, v in base.items():
                    cfg.setdefault(k, v)
                for k, v in base['settings'].items():
                    cfg['settings'].setdefault(k, v)
                engine.upgrade(cfg)
                engine.ensure_ha(cfg, c['config'])      # un file importato non puo' togliere zona HA e cluster
                for sec in SECTIONS[:-1]:
                    normalize_section(cfg, sec)
                errs, warns = engine.validate(cfg)
                if errs:
                    return 400, {"error": "Configurazione non valida", "errors": errs}
                save_candidate(cfg, c['rev'] + 1)
                audit(user, 'import-config', 'rules=%d nat=%d routes=%d' % (len(cfg['rules']), len(cfg['nat_rules']), len(cfg['routes'])), ip)
                return 200, {"rev": c['rev'] + 1, "config": cfg, "warnings": warns}

        if path == '/api/import/legacy' and method == 'POST':
            src = str(b.get('source', 'text'))
            try:
                if src == 'live':
                    text = ipt_save(('filter', 'nat'))
                else:
                    text = str(b.get('text', ''))
                if len(text) > 4_000_000 or text.count('\n') > 30000:
                    return 400, {"error": "Input troppo grande (max 30000 righe): importa a blocchi"}
                with LOCK:
                    c = load_candidate()
                    ifs = [i['name'] for i in interfaces()] if b.get('create_zones', True) else []
                    new, rep = importer.run_import(c['config'], text, bool(b.get('create_zones', True)), ifs)
                    if b.get('apply'):
                        ok_w, why = cluster.writable()
                        if not ok_w:
                            return 409, {"error": "Nodo in sola lettura: %s" % why}
                        if int(b.get('rev', -1)) != c['rev']:
                            return 409, {"error": "La configurazione e' cambiata (un altro admin?). Ricarica la pagina."}
                        if rep['errors']:
                            return 400, {"error": "Import non valido", "report": rep}
                        save_candidate(new, c['rev'] + 1)
                        audit(user, 'import-legacy', '%s: %s' % (src, json.dumps(rep['stats'])), ip)
                        rep['rev'] = c['rev'] + 1
                        return 200, {"applied": True, "report": rep, "config": new, "rev": c['rev'] + 1}
                return 200, {"applied": False, "report": rep}
            except ValueError as e:
                return 400, {"error": str(e)}
            except RuntimeError as e:
                return 500, {"error": str(e)}

        if path == '/api/config/revert' and method == 'POST':
            with LOCK:
                c = load_candidate()
                r = load_running()
                save_candidate(engine.ensure_ha(r['config'] if r else engine.default_config(), c['config']), c['rev'] + 1)
                audit(user, 'revert-candidate', '', ip)
                return 200, {"ok": True}

        if path == '/api/config/load' and method == 'POST':
            name = os.path.basename(str(b['id']))
            d = read_json(os.path.join(PATHS['history'], name + '.json'))
            if not d:
                return 404, {"error": "versione inesistente"}
            with LOCK:
                c = load_candidate()
                engine.upgrade(d['config'])
                save_candidate(engine.ensure_ha(d['config'], c['config']), c['rev'] + 1)
                audit(user, 'load-version', name, ip)
            return 200, {"ok": True}

        if path == '/api/cluster' and method == 'GET':
            return 200, cluster.overview(fresh=bool(q.get('fresh')))
        if path == '/api/cluster/switch':
            if method == 'GET':
                return 200, switch_view()
            if method == 'POST':
                if not admin:
                    return 403, {"error": "solo admin"}
                return switch_start(s, b, self.local_ip())
        if path == '/api/cluster/switch/handoff' and method == 'POST':
            if not admin:
                return 403, {"error": "solo admin"}
            return switch_handoff(s, b, self.local_ip())
        if path == '/api/cluster/sync' and method == 'POST':
            cluster.tick()     # se il peer e' piu' recente lo scarica, non lo sovrascrive
            ok_w, why = cluster.writable()
            if not ok_w:
                return 409, {"error": "Sync to peer non disponibile qui: %s" % why}
            res = cluster.push_all()
            audit(user, 'sync-to-peer', '', ip)
            task_add('Sync to peer', user, 'ok' if all(x['ok'] for x in res) else 'error', ', '.join('%s: %s' % (x['peer'], 'ok' if x['ok'] else x['msg']) for x in res))
            return 200, {"results": res, "cluster": cluster.overview()}

        if path == '/api/status':
            c = load_candidate()
            r = load_running()
            drift = None
            try:
                if r and os.path.exists(PATHS['applied.norm']):
                    drift = engine.normalize_save(ipt_save(tables_for(r['config']))) != read_file(PATHS['applied.norm']) + "\n"
            except Exception:
                drift = None
            return 200, {"rev": c['rev'], "dirty": (r is None) or (r['config'] != c['config']),
                         "never_committed": r is None, "drift": drift, "cluster": bool(engine.cluster_of(c['config'])),
                         "last_commit": r['meta'] if r else None}

        if path == '/api/preview':
            c = load_candidate()['config']
            r = load_running()
            errs, warns = engine.check_commit(c, env())
            text = ''
            sets_txt = ''
            try:
                text, sets = engine.build(c, env())
                sets_txt = engine.sets_text(sets)
            except ValueError as e:
                errs = errs + [str(e)]
            live = ''
            try:
                live = engine.normalize_save(ipt_save(tables_for(c)))
            except Exception:
                pass
            return 200, {"errors": errs, "warnings": warns, "rules": text, "sets": sets_txt,
                         "changes": engine.config_changes(r['config'] if r else None, c),
                         "cfg_diff": engine.unified_diff(engine.cfg_json(r['config']) if r else '', engine.cfg_json(c), 'running', 'candidate'),
                         "live_diff": engine.unified_diff(live, engine.normalize_save(text) if text else '', 'live', 'nuovo')}

        if path == '/api/commit' and method == 'POST':
            return do_commit(user, str(b.get('comment', ''))[:200], bool(b.get('push', True)), ip)
        if path == '/api/commit/status' and method == 'GET':
            return 200, STAGE
        if path == '/api/tasks' and method == 'GET':
            return 200, {"tasks": list(reversed(read_json(task_path(), [])))}

        if path == '/api/system':
            return 200, system_info()
        if path == '/api/interfaces':
            return 200, {"interfaces": interfaces()}
        if path == '/api/routes/live':
            return 200, {"routes": routes_live()}
        if path == '/api/stats':
            try:
                return 200, hits_get()
            except Exception as e:
                return 200, {"hits": {}, "error": str(e)}
        if path == '/api/stats/reset' and method == 'POST':
            hits_reset()
            audit(user, 'reset-hits', '', ip)
            return 200, {"ok": True}
        if path == '/api/live':
            try:
                txt = ipt_save()
            except Exception as e:
                return 500, {"error": str(e)}
            tabs = engine.parse_save(txt)['tables']
            return 200, {"parsed": tabs.get('filter', {'chains': {}}), "nat": tabs.get('nat'), "raw": txt}
        if path == '/api/logs':
            g = lambda k, d='': (q.get(k) or [d])[0]
            try:
                if g('snap'):
                    return snap_search(g('snap'), g('q'), max(0, min(1000000, int(g('offset', '0')))), max(1, min(6000, int(g('limit', '100')))))
                last = max(0, min(525600, int(g('last', '0'))))   # minuti, calcolati con l'ora del firewall
                since = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - last * 60)) if last else g('from')
                return 200, traffic_search(g('q'), since, '' if last else g('to'), max(0, min(1000000, int(g('offset', '0')))),
                                           max(1, min(6000, int(g('limit', '100')))))
            except ValueError as e:
                return 400, {"error": str(e)}
        if path == '/api/logs/snapshot' and method == 'POST':
            return snap_create()
        if path == '/api/logstore':
            return 200, log_store_info()
        if path == '/api/history':
            return 200, {"history": history_list()}
        if path == '/api/audit':
            lines = read_file(PATHS['audit.log']).splitlines()[-max(1, min(5000, int((q.get('limit') or ['300'])[0]))):]
            return 200, {"audit": [json.loads(l) for l in reversed(lines) if l.startswith('{')]}

        if path == '/api/auth' and method == 'GET':
            return (200, load_auth()) if admin else (403, {"error": "solo admin"})
        if path == '/api/auth' and method == 'PUT':
            cfg = {k: b.get(k, ldapauth.DEFAULTS[k]) for k in ldapauth.DEFAULTS}
            cfg['port'] = int(cfg['port'])
            cfg['servers'] = [x.strip() for x in cfg['servers'] if x.strip()]
            errs = ldapauth.validate(cfg)
            if errs:
                return 400, {"error": "Configurazione AD non valida", "errors": errs}
            write_atomic(PATHS['auth.json'], json.dumps(cfg))
            cluster.changed()
            audit(user, 'auth-config', 'enabled=%s' % cfg['enabled'], ip)
            return 200, cfg
        if path == '/api/auth/test' and method == 'POST':
            cfg = {k: (b.get('config') or {}).get(k, ldapauth.DEFAULTS[k]) for k in ldapauth.DEFAULTS}
            cfg['enabled'] = True
            cfg['port'] = int(cfg['port'])
            cfg['servers'] = [x.strip() for x in cfg['servers'] if x.strip()]
            errs = ldapauth.validate(cfg)
            if errs:
                return 200, {"ok": False, "error": "; ".join(errs)}
            try:
                role = ldapauth.authenticate(cfg, str(b.get('user', '')), str(b.get('password', '')))
            except ldapauth.LDAPError as e:
                return 200, {"ok": False, "error": "AD non raggiungibile: %s" % e}
            audit(user, 'auth-test', '%s -> %s' % (str(b.get('user', ''))[:40], role), ip)
            return 200, {"ok": role is not None, "role": role,
                         "error": None if role else "credenziali errate oppure utente fuori dai gruppi configurati"}

        if path == '/api/peers/test' and method == 'POST':
            res = []
            for p in load_candidate()['config']['settings'].get('peers', []):
                if p.get('reserve'):
                    res.append({"peer": p['name'], "ok": True, "msg": "nodo di riserva: non si tocca"})
                    continue
                if CONF['dry_run']:
                    res.append({"peer": p['name'], "ok": True, "msg": "dry-run"})
                    continue
                rc, out, err = run(ssh_cmd(p, peer_apply_path() + ' --ping'), timeout=15)
                res.append({"peer": p['name'], "ok": rc == 0, "msg": (out + err).strip()[:200]})
            return 200, {"results": res}

        # utenti
        if path == '/api/users' and method == 'GET':
            if not admin:
                return 403, {"error": "solo admin"}
            return 200, {"users": [{"name": k, "role": v['role']} for k, v in load_users().items()]}
        if path == '/api/users' and method == 'POST':
            if not re.fullmatch(r'[a-z][a-z0-9_.-]{1,30}', str(b['name'])) or b.get('role') not in ('admin', 'readonly'):
                return 400, {"error": "nome utente o ruolo non validi"}
            if not pw_ok(b.get('password')):
                return 400, {"error": "password: minimo 10 caratteri"}
            set_user(str(b['name']), b['password'], b['role'])
            kill_sessions(b['name'], keep=s['token'])
            audit(user, 'user-set', b['name'], ip)
            return 200, {"ok": True}
        m = re.fullmatch(r'/api/users/([a-z][a-z0-9_.-]{1,30})', path)
        if m and method == 'DELETE':
            with LOCK:
                u = load_users()
                if m.group(1) == user or m.group(1) not in u:
                    return 400, {"error": "impossibile eliminare"}
                del u[m.group(1)]
                write_atomic(PATHS['users.json'], json.dumps(u))
                cluster.changed()
                kill_sessions(m.group(1))
            audit(user, 'user-del', m.group(1), ip)
            return 200, {"ok": True}
        m = re.fullmatch(r'/api/users/([a-z][a-z0-9_.-]{1,30})/password', path)
        if m and method == 'POST':
            if m.group(1) != user and not admin:
                return 403, {"error": "non consentito"}
            if m.group(1) == user and s.get('source') == 'ad':
                return 400, {"error": "Account Active Directory: la password si cambia in AD"}
            if m.group(1) not in load_users():
                return 404, {"error": "utente inesistente"}
            if not pw_ok(b.get('password')):
                return 400, {"error": "password: minimo 10 caratteri"}
            if m.group(1) == user and not admin and not (check_login(user, str(b.get('old', ''))) or None):
                return 400, {"error": "password attuale errata"}
            set_user(m.group(1), b['password'], None)
            kill_sessions(m.group(1), keep=s['token'] if m.group(1) == user else None)
            audit(user, 'password-change', m.group(1), ip)
            return 200, {"ok": True}

        return 404, {"error": "endpoint sconosciuto"}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # HTTPServer.server_bind fa getfqdn() = reverse DNS: puo' bloccare l'avvio se il DNS non risponde
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]

    def handle_error(self, request, client_address):
        # client che chiudono di colpo, timeout, handshake TLS falliti: rumore normale, non traceback
        et = sys.exc_info()[0]
        if et and issubclass(et, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, ssl.SSLError, EOFError)):
            return
        traceback.print_exc()


def serve():
    load_conf()
    cluster.bind(sys.modules[__name__])
    if not load_users() and not CONF.get('node'):
        print("Nessun utente: esegui  pafw.py passwd admin --role admin", file=sys.stderr)
        sys.exit(2)
    recover_pending()
    threading.Thread(target=hits_loop, daemon=True).start()
    if CONF.get('node'):
        threading.Thread(target=cluster.loop, args=(int(CONF.get('sync_interval', 15)),), daemon=True).start()
    if os.getuid() == 0:
        print("ATTENZIONE: in esecuzione come root (usa l'installer v0.2: utente 'pafw' + CAP_NET_ADMIN)", file=sys.stderr)
    srv = Server((CONF['bind'], CONF['port']), Handler)
    if os.path.exists(CONF['tls_cert']) and os.path.exists(CONF['tls_key']):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(CONF['tls_cert'], CONF['tls_key'])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        CONF['tls_active'] = True
    elif CONF.get('insecure_http'):
        print("ATTENZIONE: HTTP in chiaro (insecure_http=true)", file=sys.stderr)
    else:
        print("Certificato TLS mancante (%s). Rigenera con install.sh" % CONF['tls_cert'], file=sys.stderr)
        sys.exit(2)
    print("pafw %s in ascolto su %s:%s %s" % (engine.VERSION, CONF['bind'], CONF['port'],
                                              '[DRY-RUN]' if CONF['dry_run'] else ''), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def cluster_init(path):
    """Configurazione iniziale del cluster (scritta dall'installer): zona HA, nodi, VIP e management."""
    boot = read_json(path)
    if not boot:
        sys.exit("file di inizializzazione non valido: %s" % path)
    c = load_candidate()
    cfg = json.loads(json.dumps(c['config']))
    st = cfg['settings']
    first = not engine.cluster_of(cfg)
    st['cluster'] = boot['cluster']
    itf = boot['ha_iface']
    for z in cfg['zones']:
        if z['name'] != engine.HA_ZONE and itf in z.get('interfaces', []):
            z['interfaces'] = [i for i in z['interfaces'] if i != itf]
            print("   [!] %s tolta dalla zona %s: ora appartiene alla zona HA" % (itf, z['name']))
    z = engine.ha_zone(cfg)
    if z:
        z['interfaces'] = [itf]
    else:
        cfg['zones'].append({"name": engine.HA_ZONE, "interfaces": [itf], "description": "Comunicazione tra i nodi del cluster", "mgmt": {}})
    rows = st.setdefault('management', [])
    have = {(e.get('name'), e.get('iface')) for e in rows}
    names = {e.get('name') for e in rows}
    for e in boot.get('management', []):
        if (e['name'], e.get('iface')) not in have and e['name'] not in names:
            rows.append(e)
    st['peers'] = []
    errs, _ = engine.validate(cfg)
    if errs:
        sys.exit("Configurazione iniziale non valida:\n  - " + "\n  - ".join(errs))
    my = next((n for n in st['cluster']['nodes'] if n['name'] == CONF.get('node')), None)
    write_atomic(PATHS['candidate.json'], json.dumps({"rev": c['rev'] + 1, "config": cfg}, ensure_ascii=False))
    # solo il primario (alla prima installazione) marca la configurazione come "piu' nuova"
    if my and my['role'] == 'primary' and first:
        cluster.changed()
    print("   Zona HA su %s, nodi: %s" % (itf, ', '.join('%s=%s (%s)' % (n['name'], n['ip'], n['role']) for n in st['cluster']['nodes'])))


def main():
    a = sys.argv[1:]
    if not a or a[0] == 'serve':
        return serve()
    load_conf()
    if a[0] == 'logd':
        sys.exit(logstore.collect(log_dir(), PATHS['running.json'], log_ram_dir()))
    if a[0] == 'cluster-peer' and len(a) >= 2:
        sys.exit(cluster.peer_main(a[1:]))
    if a[0] == 'cluster-init' and len(a) >= 2:
        return cluster_init(a[1])
    if a[0] == 'passwd' and len(a) >= 2:
        role = a[a.index('--role') + 1] if '--role' in a else None
        pw = os.environ.get('PAFW_PASSWORD') or getpass.getpass('Password per %s (min 10 caratteri): ' % a[1])
        if os.environ.get('PAFW_PASSWORD') is None and getpass.getpass('Ripeti: ') != pw:
            sys.exit("Le password non coincidono")
        if not pw_ok(pw):
            sys.exit("Password troppo corta (min 10)")
        if a[1] not in load_users() and role not in ('admin', 'readonly'):
            sys.exit("Utente nuovo: specifica --role admin|readonly")
        set_user(a[1], pw, role)
        print("OK")
    elif a[0] == 'seed-lab':
        import seed_lab
        c = load_candidate()
        save_candidate(seed_lab.lab_config(), c['rev'] + 1)
        print("Configurazione demo caricata nel candidate (non ancora committata)")
    elif a[0] == 'gen':
        cfg = (load_running() or {}).get('config') if '--running' in a else load_candidate()['config']
        t, sets = engine.build(cfg, env())
        print(engine.sets_text(sets) + '@@RULES@@\n' + t if sets else t)
    else:
        print(__doc__)


if __name__ == '__main__':
    main()
