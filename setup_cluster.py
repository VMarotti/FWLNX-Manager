#!/usr/bin/env python3
"""
Rilevamento del cluster per l'installer: nodi (corosync.conf + /etc/hosts), interfaccia HA, VIP (pcs) e
accessi di management. Propone i valori, l'utente conferma con Invio o corregge.

Uscita: file JSON (--out) usato da 'pafw.py cluster-init', e file shell (--env) con NODE/ROLE/VIPS/NODE_IPS.
Non modifica la rete.
"""
import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys


def sh(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.stdout if p.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ''


def parse_corosync(text):
    """-> [(nodeid, nome, ring0_addr)]"""
    out = []
    for block in re.findall(r'\bnode\s*\{([^{}]*)\}', text):
        kv = dict(re.findall(r'^\s*(\w+)\s*:\s*(\S+)', block, re.M))
        if 'ring0_addr' in kv:
            out.append((int(kv.get('nodeid', len(out) + 1)), kv.get('name', kv['ring0_addr']), kv['ring0_addr']))
    return sorted(out)


def resolve(addr, hosts_text):
    try:
        return str(ipaddress.IPv4Address(addr))
    except ValueError:
        pass
    for ln in hosts_text.splitlines():
        t = ln.split('#')[0].split()
        if len(t) > 1 and addr in t[1:] and not t[0].startswith('127.') and ':' not in t[0]:
            return t[0]
    for ln in sh(['getent', 'ahostsv4', addr]).splitlines():
        ip = ln.split()[0]
        if not ip.startswith('127.'):
            return ip
    return ''


def parse_addrs(text):
    """uscita di 'ip -4 -o addr show' -> [(interfaccia, ip, prefisso)]"""
    return [(m.group(1).split('@')[0], m.group(2), int(m.group(3)))
            for m in re.finditer(r'^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)', text, re.M)]


def iface_for(ip, addrs):
    """interfaccia che ha l'IP, altrimenti quella la cui rete lo contiene (VIP presente su un altro nodo)."""
    for i, a, _ in addrs:
        if a == ip:
            return i
    for i, a, p in addrs:
        if i != 'lo' and ipaddress.IPv4Address(ip) in ipaddress.IPv4Network('%s/%d' % (a, p), strict=False):
            return i
    return ''


def ask(prompt, default, assume_yes):
    if assume_yes:
        print('%s [%s]' % (prompt, default))
        return default
    try:
        v = input('%s [%s]: ' % (prompt, default)).strip()
    except EOFError:
        v = ''
    return v or default


def ask_ip(prompt, default, assume_yes):
    while True:
        v = ask(prompt, default, assume_yes)
        try:
            return str(ipaddress.IPv4Address(v))
        except ValueError:
            print('  IP non valido: %s' % v)
            if assume_yes:
                sys.exit(1)
            default = ''


def ask_sources(prompt, default, assume_yes):
    while True:
        v = ask(prompt, default or 'any', assume_yes)
        items = [x for x in re.split(r'[,\s]+', v) if x]
        if items == ['any'] or not items:
            return []
        try:
            return [str(ipaddress.IPv4Network(x, strict=False)) if '/' in x else str(ipaddress.IPv4Address(x)) for x in items]
        except ValueError as e:
            print('  valore non valido: %s' % e)
            if assume_yes:
                sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    ap.add_argument('--env', required=True)
    ap.add_argument('--yes', action='store_true')
    ap.add_argument('--node', default='')
    a = ap.parse_args()

    etc = os.environ.get('PAFW_ETC', '/etc')
    nodes = parse_corosync(read(os.path.join(etc, 'corosync', 'corosync.conf')))
    if len(nodes) < 2:
        sys.exit('Non trovo il cluster: /etc/corosync/corosync.conf senza nodi. Esegui su un nodo del cluster.')
    hosts = read(os.path.join(etc, 'hosts'))
    addrs = parse_addrs(sh(['ip', '-4', '-o', 'addr', 'show']))
    local_ips = {x[1] for x in addrs}

    info = [{"id": i, "name": n, "ip": resolve(r, hosts)} for i, n, r in nodes]
    names = [x['name'] for x in info]
    me = a.node or next((x['name'] for x in info if x['ip'] in local_ips), '')
    if me not in names:
        host = socket.gethostname()
        me = next((n for n in names if n in (host, host.split('.')[0])), '')
    if me not in names:
        me = ask('Quale di questi nodi e\' QUESTA macchina? (%s)' % ', '.join(names), names[0], a.yes)
    if me not in names:
        sys.exit('Nodo sconosciuto: %s' % me)

    print('\n== Cluster rilevato (Invio = confermi il valore tra parentesi quadre)')
    for k, x in enumerate(info):
        x['role'] = 'primary' if k == 0 else 'secondary' if k == 1 else 'spare'
        label = {'primary': 'primario, con GUI', 'secondary': 'secondario, con GUI', 'spare': 'riserva: solo NAT e rotte'}[x['role']]
        x['ip'] = ask_ip('IP HA di %s (%s)%s' % (x['name'], label, ' <- questa macchina' if x['name'] == me else ''), x['ip'], a.yes)
    mine = next(x for x in info if x['name'] == me)

    detected = iface_for(mine['ip'], addrs)
    ctd = re.search(r'^\s*Interface\s+(\S+)', read(os.path.join(etc, 'conntrackd', 'conntrackd.conf')), re.M)
    if ctd and detected and ctd.group(1) != detected:
        print('  [!] conntrackd usa %s ma l\'IP HA sta su %s: controlla' % (ctd.group(1), detected))
    ifaces = sorted({i for i, _, _ in addrs if i != 'lo'})
    while True:
        ha = ask('Interfaccia HA di questa macchina', detected or (ctd.group(1) if ctd else ''), a.yes)
        if ha in ifaces:
            break
        print('  Interfaccia inesistente. Disponibili: %s' % ', '.join(ifaces))
        if a.yes:
            sys.exit(1)

    found = []
    for v in re.findall(r'^\s*ip=(\d+\.\d+\.\d+\.\d+)', sh(['pcs', 'resource', 'config']), re.M):
        if v not in found:
            found.append(v)
    while True:
        raw = ask('VIP del cluster (separati da virgola)', ', '.join(found), a.yes)
        try:
            vips = [str(ipaddress.IPv4Address(x)) for x in re.split(r'[,\s]+', raw) if x]
            break
        except ValueError as e:
            print('  %s' % e)
            if a.yes:
                sys.exit(1)

    boot = {"cluster": {"nodes": [{"name": x['name'], "ip": x['ip'], "role": x['role']} for x in info], "vips": vips},
            "ha_iface": ha, "management": []}

    if mine['role'] == 'primary':
        print('\n== Accesso alla GUI e a SSH (chain INPUT). Si cambia poi in Device > Management')
        client = (os.environ.get('SSH_CLIENT', '').split() or [''])[0]
        if client:
            print('   Sei collegato da %s: deve essere compreso in cio\' che autorizzi, o il commit verra\' rifiutato.' % client)
        default_ifs = [i for i in dict.fromkeys(iface_for(v, addrs) for v in vips) if i and i != ha]
        raw = ask('Interfacce da cui si raggiunge la GUI (VIP e IP del nodo)', ', '.join(default_ifs) or (ifaces[0] if ifaces else ''), a.yes)
        for itf in [x for x in re.split(r'[,\s]+', raw) if x]:
            if itf not in ifaces:
                print('  [!] %s non esiste: saltata' % itf)
                continue
            own = [(ip, p) for i, ip, p in addrs if i == itf]
            print('   %s: %s   (vuoto/any = qualsiasi indirizzo: sconsigliato verso Internet)' % (itf, ', '.join('%s/%d' % x for x in own)))
            src = ask_sources('IP o subnet autorizzati su %s' % itf, '', a.yes)
            boot['management'].append({"name": "mgmt-" + re.sub(r'[^A-Za-z0-9_.-]', '-', itf), "iface": itf, "sources": src, "gui": True,
                                       "ssh": True, "ping": True, "tcp_ports": "", "udp_ports": "", "disabled": False, "comment": ""})

    with open(a.out, 'w') as f:
        json.dump(boot, f, indent=1)
    safe = re.compile(r'^[A-Za-z0-9._-]+\Z')
    if not safe.match(me):
        sys.exit('nome nodo non valido')
    with open(a.env, 'w') as f:
        f.write("NODE='%s'\nROLE='%s'\nVIPS='%s'\nNODE_IP='%s'\nHA_IF='%s'\nPEER_IPS='%s'\n"
                % (me, mine['role'], ' '.join(vips), mine['ip'], ha if safe.match(ha) else '', ' '.join(x['ip'] for x in info if x['name'] != me)))
    print('\n== Questa macchina: %s, ruolo %s' % (me, mine['role']))


if __name__ == '__main__':
    main()
