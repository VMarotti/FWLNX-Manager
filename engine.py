"""
pafw engine - modello dati, validazione e generazione ruleset iptables.

Modello:
  zone            -> gruppo di interfacce
  address         -> ip-netmask | ip-range
  address group   -> insieme (annidabile) di address / group
  service         -> tcp | udp | icmp | other
  service group   -> insieme (annidabile) di service / group
  security rule   -> from zone(s), source, to zone(s), destination, service, action
  default rules   -> intrazone (allow) / interzone (deny)
  nat rule        -> (opzionale) from/to zone, source, destination, service + traduzione:
                     nessuna (no-NAT / pass-through), source (SNAT/MASQUERADE/NETMAP), destination (DNAT)

Il generatore produce un file in formato iptables-restore: tabella filter e, se abilitato, nat.
Per ogni coppia di zone (src,dst) esiste una catena PF_<src>_<dst> con le regole
nell'ordine della policy, chiusa dalla default rule intrazone/interzone.
"""
import copy
import difflib
import hashlib
import ipaddress
import json
import re

VERSION = "1.0.0"
NFLOG_GROUP = 77          # gruppo NFLOG letto da pafw-logd (logstore.NFLOG_GROUP)

NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.\- ]{0,62}\Z')
ZONE_RE = re.compile(r'^[A-Za-z0-9_-]{1,31}\Z')
IFACE_RE = re.compile(r'^[A-Za-z0-9_.@-]{1,14}\+?\Z')
HOST_RE = re.compile(r'^[A-Za-z0-9_.-]{1,253}\Z')
PROTO_RE = re.compile(r'^[A-Za-z0-9-]{1,20}\Z')
KNOWN_PROTOS = {'gre', 'esp', 'ah', 'vrrp', 'ospf', 'igmp', 'sctp', 'ipip', 'ipencap', 'udplite', 'pim', 'rsvp', 'eigrp', 'l2tp', 'icmp', 'tcp', 'udp', 'all'}


ICMP_TYPES = set('''any echo-request echo-reply destination-unreachable network-unreachable host-unreachable protocol-unreachable
port-unreachable fragmentation-needed source-route-failed network-unknown host-unknown network-prohibited host-prohibited
TOS-network-unreachable TOS-host-unreachable communication-prohibited host-precedence-violation precedence-cutoff source-quench
redirect network-redirect host-redirect TOS-network-redirect TOS-host-redirect router-advertisement router-solicitation time-exceeded
ttl-zero-during-transit ttl-zero-during-reassembly parameter-problem ip-header-bad required-option-missing timestamp-request
timestamp-reply address-mask-request address-mask-reply'''.split())


def icmp_ok(t):
    t = str(t or '').strip()
    return t == '' or t in ICMP_TYPES or bool(re.fullmatch(r'\d{1,3}(/\d{1,3})?', t))


def proto_ok(p):
    p = str(p or '').strip().lower()
    return bool(PROTO_RE.match(p)) and (p in KNOWN_PROTOS or (p.isdigit() and 0 <= int(p) <= 255))
ICMP_RE = re.compile(r'^[A-Za-z0-9-]+(/[0-9]+)?\Z')
ACTIONS = ("allow", "drop", "reject")
NAT_SRC_TYPES = ("none", "dynamic-ip-and-port", "static-ip")
NAT_DST_TYPES = ("none", "static")
RULE_TYPES = ("universal", "intrazone", "interzone")
MAX_EXPANSION = 3000
SET_THRESHOLD = 3          # liste di almeno 3 indirizzi -> ipset
MAX_SET_ELEMENTS = 65536

SERVICE_SEED = [
    {"name": "ssh", "protocol": "tcp", "dport": "22", "sport": "", "icmp_type": "", "proto": "", "description": "SSH"},
    {"name": "service-http", "protocol": "tcp", "dport": "80", "sport": "", "icmp_type": "", "proto": "", "description": ""},
    {"name": "service-https", "protocol": "tcp", "dport": "443", "sport": "", "icmp_type": "", "proto": "", "description": ""},
    {"name": "dns-udp", "protocol": "udp", "dport": "53", "sport": "", "icmp_type": "", "proto": "", "description": ""},
    {"name": "dns-tcp", "protocol": "tcp", "dport": "53", "sport": "", "icmp_type": "", "proto": "", "description": ""},
    {"name": "ntp", "protocol": "udp", "dport": "123", "sport": "", "icmp_type": "", "proto": "", "description": ""},
    {"name": "rdp", "protocol": "tcp", "dport": "3389", "sport": "", "icmp_type": "", "proto": "", "description": ""},
    {"name": "icmp-all", "protocol": "icmp", "dport": "", "sport": "", "icmp_type": "", "proto": "", "description": "ping & co"},
]


def default_config():
    return {
        "schema": 1,
        "next_id": 1,
        "zones": [],
        "addresses": [],
        "address_groups": [],
        "services": copy.deepcopy(SERVICE_SEED),
        "service_groups": [],
        "rules": [],
        "nat_rules": [],
        "routes": [],
        "settings": {
            "management": [],
            "gui_on_vip": False,
            "cluster": {},
            "hostname": "",
            "ssh_port": 22,
            "mgmt_sources": [],
            "system_accepts": [],
            "intrazone_action": "allow",
            "intrazone_log": False,
            "interzone_action": "drop",
            "interzone_log": True,
            "log_all": True,
            "log_store": True,
            "log_days": 2,
            "log_max_mb": 10240,
            "use_ipset": True,
            "peers": [],
            "raw_input": "",
            "raw_forward": "",
            "manage_nat": False,
            "raw_nat": "",
        },
    }


def upgrade(cfg):
    """Completa una configurazione creata da una versione precedente."""
    cfg.setdefault('nat_rules', [])
    cfg.setdefault('routes', [])
    st = cfg.setdefault('settings', {})
    st.setdefault('cluster', {})
    if 'management' not in st:
        _migrate_management(cfg)
    st.setdefault('use_ipset', True)
    st.setdefault('gui_on_vip', False)
    if 'log_all' not in st:          # prima della 0.9.3: log nel kernel con rate-limit
        st['log_all'] = True
        st['log_days'] = 2 if st.get('log_days', 3) == 3 else st['log_days']
        st['log_max_mb'] = 10240
    st.setdefault('log_store', True)
    st.setdefault('log_days', 2)
    st.setdefault('log_max_mb', 10240)
    st.pop('log_rate', None)
    st.pop('log_burst', None)
    st.pop('safe_mode_seconds', None)
    st.setdefault('manage_nat', False)
    st.setdefault('raw_nat', '')
    for p in st.get('peers', []):
        p.setdefault('reserve', False)
    for r in cfg.get('nat_rules', []):
        r.setdefault('description', '')
        r.setdefault('disabled', False)
        r.setdefault('src_trans', {"type": "none"})
        r.setdefault('dst_trans', {"type": "none"})
    return cfg


def _migrate_management(cfg):
    """Vecchie impostazioni (mgmt_sources, mgmt per zona) -> elenco unico Device > Management."""
    st = cfg['settings']
    out = []
    if st.get('mgmt_sources'):
        out.append({"name": "permitted-ip", "iface": "", "sources": list(st['mgmt_sources']), "gui": True,
                    "ssh": True, "ping": False, "tcp_ports": "", "udp_ports": "", "disabled": False, "comment": ""})
    for z in cfg.get('zones', []):
        mg = z.get('mgmt') or {}
        if not isinstance(mg, dict) or not (mg.get('gui') or mg.get('ssh') or mg.get('icmp')):
            continue
        for itf in z.get('interfaces', []):
            out.append({"name": "%s-%s" % (z.get('name', 'zona'), itf), "iface": itf, "sources": list(mg.get('sources') or []),
                        "gui": bool(mg.get('gui')), "ssh": bool(mg.get('ssh')), "ping": bool(mg.get('icmp')),
                        "tcp_ports": "", "udp_ports": "", "disabled": False, "comment": ""})
        z['mgmt'] = {}
    st['management'] = out
    st['mgmt_sources'] = []


# ----------------------------------------------------------------------------
# cluster HA
# ----------------------------------------------------------------------------

HA_ZONE = 'HA'
NODE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z')
ROLES = ('primary', 'secondary', 'spare')


def cluster_of(cfg):
    c = (cfg.get('settings') or {}).get('cluster') or {}
    return c if isinstance(c, dict) and c.get('nodes') else None


def ha_zone(cfg):
    return next((z for z in cfg.get('zones', []) if z.get('name') == HA_ZONE), None)


def ensure_ha(cfg, ref):
    """Se 'ref' (config di riferimento) e' un cluster, garantisce che cfg conservi zona HA e definizione del cluster
    (import, caricamento di versioni vecchie, revert non possono cancellarle)."""
    cl = cluster_of(ref)
    if not cl:
        return cfg
    st = cfg.setdefault('settings', {})
    if not cluster_of(cfg):
        st['cluster'] = copy.deepcopy(cl)
    rz = ha_zone(ref)
    z = ha_zone(cfg)
    if rz and (not z or not z.get('interfaces')):
        keep = copy.deepcopy(rz)
        cfg['zones'] = [x for x in cfg.get('zones', []) if x.get('name') != HA_ZONE]
        for x in cfg['zones']:
            x['interfaces'] = [i for i in x.get('interfaces', []) if i not in keep['interfaces']]
        cfg['zones'].append(keep)
    return cfg


def validate_cluster(cfg, err, W):
    st = cfg.get('settings') or {}
    c = st.get('cluster') or {}
    if not c:
        return
    if not isinstance(c, dict) or not isinstance(c.get('nodes'), list):
        return err("Cluster: definizione non valida")
    z = ha_zone(cfg)
    if not z:
        err("La zona %s e' obbligatoria in un cluster: non puo' essere eliminata o rinominata" % HA_ZONE)
    elif not z.get('interfaces'):
        err("La zona %s deve avere almeno un'interfaccia fisica" % HA_ZONE)
    else:
        for i in z['interfaces']:
            if i == 'lo' or i.startswith(('lo:', 'virbr', 'docker')):
                err("Zona %s: serve un'interfaccia fisica, non '%s'" % (HA_ZONE, i))
    names, ips = set(), set()
    if not (2 <= len(c['nodes']) <= 8):
        err("Cluster: servono da 2 a 8 nodi")
    for n in c['nodes']:
        if not isinstance(n, dict) or not NODE_NAME_RE.match(str(n.get('name', ''))):
            err("Cluster: nome nodo non valido")
            continue
        try:
            ip = str(ipaddress.IPv4Address(str(n.get('ip', ''))))
        except ValueError:
            err("Cluster: IP HA non valido per %s" % n['name'])
            continue
        if n['name'] in names or ip in ips:
            err("Cluster: nome o IP duplicato (%s %s)" % (n['name'], ip))
        names.add(n['name'])
        ips.add(ip)
        if n.get('role') not in ROLES:
            err("Cluster: ruolo non valido per %s" % n['name'])
    if sum(1 for n in c['nodes'] if isinstance(n, dict) and n.get('role') == 'primary') != 1:
        err("Cluster: deve esserci un solo nodo primario")
    for v in c.get('vips', []):
        try:
            ipaddress.IPv4Address(str(v))
        except ValueError:
            err("Cluster: VIP non valido: %s" % str(v)[:40])


# ----------------------------------------------------------------------------
# management (chain INPUT)
# ----------------------------------------------------------------------------

def _mgmt_sources(cfg, entry):
    """Sorgenti di una riga di management: IP/subnet scritti a mano oppure nomi di Address/Group."""
    out = []
    for s in entry.get('sources') or []:
        s = str(s).strip()
        if s in ('', 'any'):
            return []
        if _is_ip_net(s):
            out.append(('net', _norm_net(s)))
        else:
            out += resolve_addresses(cfg, [s])
    return out


def validate_management(cfg, err, W):
    st = cfg.get('settings') or {}
    rows = st.get('management', [])
    if not isinstance(rows, list):
        return err("Management: deve essere un elenco")
    seen = set()
    addr = {a.get('name') for a in cfg.get('addresses', [])} | {g.get('name') for g in cfg.get('address_groups', [])}
    for i, e in enumerate(rows):
        if not isinstance(e, dict):
            err("Management: riga %d non valida" % (i + 1))
            continue
        n = str(e.get('name', ''))
        if not NAME_RE.match(n):
            err("Management '%s': nome non valido" % n[:40])
        if n in seen:
            err("Management '%s': nome duplicato" % n)
        seen.add(n)
        itf = str(e.get('iface', ''))
        if itf and not IFACE_RE.match(itf):
            err("Management '%s': interfaccia non valida" % n)
        src = e.get('sources') or []
        if not isinstance(src, list):
            err("Management '%s': sorgenti non valide" % n)
            continue
        for s in src:
            if str(s) != 'any' and not _is_ip_net(str(s)) and s not in addr:
                err("Management '%s': '%s' non e' un IP, una subnet o un oggetto Address" % (n, str(s)[:40]))
        for k in ('tcp_ports', 'udp_ports'):
            try:
                if len(parse_ports(str(e.get(k, '') or ''))) > 15:
                    err("Management '%s': massimo 15 porte" % n)
            except ValueError as ex:
                err("Management '%s': %s" % (n, ex))
        if not (e.get('gui') or e.get('ssh') or e.get('ping') or e.get('tcp_ports') or e.get('udp_ports')):
            err("Management '%s': scegli almeno un servizio (HTTPS, SSH, Ping o una porta)" % n)


def gui_allows(cfg, ip, service='gui'):
    """True se l'IP sorgente ha accesso al servizio (l'interfaccia di arrivo non e' nota)."""
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return True
    if a.is_loopback:
        return True
    st = cfg['settings']

    def inside(lst):
        if not lst:
            return True
        for kind, v in lst:          # ('net', cidr) | ('range', a-b)
            if kind == 'range':
                lo, _, hi = v.partition('-')
                if ipaddress.IPv4Address(lo.strip()) <= a <= ipaddress.IPv4Address(hi.strip()):
                    return True
            elif a in ipaddress.IPv4Network(v, strict=False):
                return True
        return False

    for e in st.get('management', []):
        if not e.get('disabled') and e.get(service) and inside(_mgmt_sources(cfg, e)):
            return True
    if st.get('mgmt_sources') and inside(resolve_addresses(cfg, st['mgmt_sources'])):
        return True
    for z in cfg.get('zones', []):
        mg = z.get('mgmt') or {}
        if mg.get(service) and z.get('interfaces') and inside(resolve_addresses(cfg, mg.get('sources', [])) if mg.get('sources') else []):
            return True
    cl = cluster_of(cfg)
    return bool(cl) and ip in [n.get('ip') for n in cl['nodes']]


def nat_only(text):
    """Estrae la sola tabella nat da un ruleset generato ('' se non c'e')."""
    lines = text.splitlines()
    if '*nat' not in lines:
        return ''
    i = lines.index('*nat')
    j = lines.index('COMMIT', i)
    return '\n'.join(lines[i:j + 1]) + '\n'


# ----------------------------------------------------------------------------
# utilita'
# ----------------------------------------------------------------------------

def parse_ports(s):
    """'80, 443, 8000-8010' -> ['80','443','8000:8010']"""
    out = []
    for part in re.split(r'[,\s]+', (s or '').strip()):
        if not part:
            continue
        m = re.fullmatch(r'(\d{1,5})(?:-(\d{1,5}))?', part)
        if not m:
            raise ValueError("porta non valida: %r" % part)
        a = int(m.group(1))
        b = int(m.group(2) or a)
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise ValueError("porta fuori range: %r" % part)
        out.append(str(a) if a == b else "%d:%d" % (a, b))
    return out


def _chunk_ports(ports):
    """multiport accetta max 15 porte (un range pesa 2)."""
    chunks, cur, w = [], [], 0
    for p in ports:
        pw = 2 if ':' in p else 1
        if w + pw > 15:
            chunks.append(cur)
            cur, w = [], 0
        cur.append(p)
        w += pw
    if cur:
        chunks.append(cur)
    return chunks


def _port_frags(ports, which):
    """which = 'sport' | 'dport'. Ritorna lista di frammenti ('' se nessuna porta)."""
    if not ports:
        return ['']
    if len(ports) == 1:
        return ['--%s %s' % (which, ports[0])]
    return ['-m multiport --%ss %s' % (which, ','.join(c)) for c in _chunk_ports(ports)]


def _is_ip_net(v):
    try:
        ipaddress.IPv4Network(v, strict=False)
        return True
    except Exception:
        return False


def _norm_net(v):
    n = ipaddress.IPv4Network(v, strict=False)
    return str(n) if n.prefixlen != 32 else str(n.network_address) + "/32"


def _parse_range(v):
    a, b = [x.strip() for x in v.split('-', 1)]
    ia, ib = ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)
    if ia > ib:
        raise ValueError("range invertito")
    return "%s-%s" % (ia, ib)


def zone_chain_names(zones):
    """Nome catena univoco (<=28 char) per ogni coppia ordinata di zone."""
    used, out = set(), {}
    for s in zones:
        for d in zones:
            base = "PF_%s_%s" % (re.sub(r'[^A-Za-z0-9]', '', s['name'])[:10],
                                  re.sub(r'[^A-Za-z0-9]', '', d['name'])[:10])
            name, n = base, 1
            while name in used:
                n += 1
                name = "%s%d" % (base, n)
            used.add(name)
            out[(s['name'], d['name'])] = name
    return out


# ----------------------------------------------------------------------------
# risoluzione oggetti
# ----------------------------------------------------------------------------

def resolve_addresses(cfg, names, _stack=()):
    """None = any. Altrimenti lista di ('net', cidr) | ('range', a-b) senza duplicati."""
    if not names or 'any' in names:
        return None
    amap = {a['name']: a for a in cfg['addresses']}
    gmap = {g['name']: g for g in cfg['address_groups']}
    out, seen = [], set()

    def walk(n, stack):
        if n in stack:
            raise ValueError("ciclo nei gruppi indirizzi: %s" % " > ".join(stack + (n,)))
        if n in amap:
            a = amap[n]
            item = ('net', _norm_net(a['value'])) if a['type'] == 'ip-netmask' else ('range', _parse_range(a['value']))
            if item not in seen:
                seen.add(item)
                out.append(item)
        elif n in gmap:
            for m in gmap[n]['members']:
                walk(m, stack + (n,))
        else:
            raise ValueError("indirizzo/gruppo inesistente: %s" % n)

    for n in names:
        walk(n, _stack)
    return out


def resolve_services(cfg, names):
    """None = any. Altrimenti lista di dict servizio."""
    if not names or 'any' in names:
        return None
    smap = {s['name']: s for s in cfg['services']}
    gmap = {g['name']: g for g in cfg['service_groups']}
    out, seen = [], set()

    def walk(n, stack):
        if n in stack:
            raise ValueError("ciclo nei gruppi servizi: %s" % " > ".join(stack + (n,)))
        if n in smap:
            if n not in seen:
                seen.add(n)
                out.append(smap[n])
        elif n in gmap:
            for m in gmap[n]['members']:
                walk(m, stack + (n,))
        else:
            raise ValueError("servizio/gruppo inesistente: %s" % n)

    for n in names:
        walk(n, ())
    return out


class _Ctx:
    """Raccoglie gli ipset richiesti. I nomi derivano dal contenuto (sha1): stesso contenuto = stesso set,
    quindi un set gia' in uso non cambia mai e il rollback alla versione precedente resta esatto."""

    def __init__(self, use_sets):
        self.use_sets = use_sets
        self.sets = {}

    def register(self, addrs):
        cidrs = set()
        for kind, val in addrs:
            if kind == 'net':
                cidrs.add(val)
            else:
                a, b = val.split('-')
                for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)):
                    cidrs.add(str(n))
        ordered = sorted(cidrs, key=lambda c: (int(ipaddress.IPv4Network(c).network_address), ipaddress.IPv4Network(c).prefixlen))
        if len(ordered) > MAX_SET_ELEMENTS:
            raise ValueError("Lista indirizzi troppo grande (%d > %d elementi)" % (len(ordered), MAX_SET_ELEMENTS))
        name = 'pf_' + hashlib.sha1('\n'.join(ordered).encode()).hexdigest()[:14]
        self.sets[name] = ordered
        return name


def sets_text(sets):
    """Formato per `ipset restore -exist`."""
    out = []
    for name, members in sorted(sets.items()):
        hs = 64
        while hs < len(members) and hs < 65536:
            hs *= 2
        out.append('create %s hash:net family inet hashsize %d maxelem %d' % (name, hs, MAX_SET_ELEMENTS))
        out += ['add %s %s' % (name, m) for m in members]
    return "\n".join(out) + "\n" if out else ""


def _addr_frags(addrs, direction, ctx=None):
    if addrs is None:
        return ['']
    if ctx is not None and ctx.use_sets and len(addrs) >= SET_THRESHOLD:
        return ['-m set --match-set %s %s' % (ctx.register(addrs), direction)]
    flag = '-s' if direction == 'src' else '-d'
    out = []
    for kind, val in addrs:
        if kind == 'net':
            out.append('%s %s' % (flag, val))
        else:
            out.append('-m iprange --%s-range %s' % (direction, val))
    return out


def _svc_frags(svcs):
    """Lista di (frammento, protocollo) per i servizi risolti."""
    if svcs is None:
        return [('', '')]
    out = []
    for s in svcs:
        p = s['protocol']
        if p in ('tcp', 'udp'):
            for sf in _port_frags(parse_ports(s.get('sport', '')), 'sport'):
                for df in _port_frags(parse_ports(s.get('dport', '')), 'dport'):
                    out.append((' '.join(x for x in ('-p ' + p, sf, df) if x), p))
        elif p == 'icmp':
            t = (s.get('icmp_type') or '').strip()
            out.append(('-p icmp' + (' --icmp-type %s' % t if t else ''), 'icmp'))
        else:
            out.append(('-p %s' % s['proto'].strip(), s['proto'].strip()))
    return out


# ----------------------------------------------------------------------------
# validazione
# ----------------------------------------------------------------------------

# ----------------------------------------------------------------------------
# Oggetti "al volo": nelle regole si puo' scrivere direttamente  tcp/23, udp/53, tcp/8000-8010, icmp,
# 10.0.0.5, 10.0.0.0/24, 10.0.0.1-10.0.0.9  e l'oggetto viene creato (o riusato) in automatico.
# ----------------------------------------------------------------------------

_IP_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}\Z')


def parse_service_spec(spec):
    """'tcp/23' 'udp/53' 'tcp/80,443' 'tcp/8000-8010' 'tcp' 'icmp' 'icmp/echo-request' 'proto/47' 'gre'
    -> (nome, dict servizio) oppure ValueError."""
    sp = str(spec or '').strip().lower().replace(' ', '')
    if not sp:
        raise ValueError("servizio vuoto")
    proto, _, rest = sp.partition('/')
    base = {"sport": "", "dport": "", "icmp_type": "", "proto": "", "description": "creato dalla regola"}
    if proto in ('tcp', 'udp'):
        ports = parse_ports(rest) if rest else []
        canon = ','.join(p.replace(':', '-') for p in ports)
        nm = '%s-%s' % (proto, canon.replace(',', '_') if canon else 'any')
        return nm, dict(base, protocol=proto, dport=canon)
    if proto == 'icmp':
        if rest and not icmp_ok(rest):
            raise ValueError("icmp-type non valido: %r (es. icmp/echo-request)" % rest)
        return 'icmp-%s' % (rest.replace('/', '_') or 'any'), dict(base, protocol='icmp', icmp_type=rest)
    if proto == 'proto':
        pr = rest
    elif rest == '' and proto not in ('tcp', 'udp', 'icmp'):
        pr = proto
    else:
        raise ValueError("servizio non riconosciuto: %r (usa per es. tcp/23, udp/53, tcp/8000-8010, icmp, proto/47)" % spec)
    if not proto_ok(pr):
        raise ValueError("protocollo IP non valido: %r (nome noto come gre/esp/vrrp/ospf oppure numero 0-255)" % pr)
    return 'proto-%s' % pr, dict(base, protocol='other', proto=pr)


def parse_address_spec(spec):
    """'10.0.0.5' '10.0.0.0/24' '10.0.0.1-10.0.0.9' -> (nome, dict indirizzo) oppure ValueError."""
    sp = str(spec or '').strip()
    base = {"description": "creato dalla regola"}
    try:
        if '-' in sp:
            a, b = [x.strip() for x in sp.split('-', 1)]
            ia, ib = ipaddress.ip_address(a), ipaddress.ip_address(b)
            if ia.version != 4 or ib.version != 4 or int(ia) > int(ib):
                raise ValueError
            return 'R-%s_%s' % (a, b), dict(base, type='ip-range', value='%s-%s' % (a, b))
        net = ipaddress.ip_network(sp, strict=False)
        if net.version != 4:
            raise ValueError("solo IPv4")
        if net.prefixlen == 32:
            return 'H-%s' % net.network_address, dict(base, type='ip-netmask', value=str(net.network_address) + '/32')
        return 'N-%s_%d' % (net.network_address, net.prefixlen), dict(base, type='ip-netmask', value=str(net))
    except ValueError as e:
        raise ValueError("indirizzo non valido: %r (usa 10.0.0.5, 10.0.0.0/24 oppure 10.0.0.1-10.0.0.9)" % sp) from e


def _ensure(cfg, key, spec, parser, same):
    nm, obj = parser(spec)
    for o in cfg[key]:
        if same(o, obj):
            return o['name']
    base, i = nm, 1
    taken = {x['name'] for x in cfg[key]} | {g['name'] for g in cfg.get(key[:-1] + '_groups', [])}
    while nm in taken:
        i += 1
        nm = '%s-%d' % (base, i)
    cfg[key].append(dict(obj, name=nm))
    return nm


def _same_svc(o, n):
    if o.get('protocol') != n['protocol'] or (o.get('sport') or '') or o.get('description') == 'x':
        return False
    if n['protocol'] in ('tcp', 'udp'):
        return parse_ports(o.get('dport', '')) == parse_ports(n['dport'])
    if n['protocol'] == 'icmp':
        return (o.get('icmp_type') or '') == n['icmp_type']
    return (o.get('proto') or '').lower() == n['proto']


def _same_addr(o, n):
    return o.get('type') == n['type'] and str(o.get('value', '')).replace(' ', '') == n['value']


def resolve_inline(cfg, rule, fields):
    """Sostituisce, nei campi indicati di una regola, le scritture dirette (tcp/23, 10.0.0.5...) con il nome
    di un oggetto creato/riusato. I nomi gia' esistenti e 'any' restano invariati. ValueError se non valido."""
    for f in fields:
        out = []
        for x in rule.get(f) or []:
            x = str(x).strip()
            if f == 'service':
                known = {s['name'] for s in cfg['services']} | {g['name'] for g in cfg['service_groups']}
                x = x if (x == 'any' or x in known) else _ensure(cfg, 'services', x, parse_service_spec, _same_svc)
            else:
                known = {a['name'] for a in cfg['addresses']} | {g['name'] for g in cfg['address_groups']}
                x = x if (x == 'any' or x in known) else _ensure(cfg, 'addresses', x, parse_address_spec, _same_addr)
            if x not in out:
                out.append(x)
        rule[f] = out


ROUTE_DEV_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}\Z')


def parse_route_dest(v):
    """'default' oppure rete IPv4 CIDR (anche IP singolo = /32). -> stringa canonica o None"""
    v = (v or '').strip()
    if v.lower() in ('default', '0.0.0.0/0'):
        return 'default'
    if not re.match(r'^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?\Z', v):
        return None
    try:
        n = ipaddress.ip_network(v if '/' in v else v + '/32', strict=True)
    except ValueError:
        return None
    return str(n)


def route_lines(cfg):
    """Rotte attive in forma 'dest gw dev metric' ('-' = assente): formato letto da pafw-routes."""
    out = []
    for r in cfg.get('routes', []):
        if r.get('disabled'):
            continue
        d = parse_route_dest(r.get('destination'))
        out.append('%s %s %s %s' % (d, (r.get('gateway') or '').strip() or '-', (r.get('interface') or '').strip() or '-',
                                    str(r['metric']).strip() if str(r.get('metric', '')).strip() != '' else '-'))
    return out


def validate_routes(cfg, err, W):
    names, keys = set(), {}
    zif = {i for z in cfg.get('zones', []) for i in z.get('interfaces', [])}
    for r in cfg.get('routes', []):
        n = r.get('name', '')
        if not NAME_RE.match(n or ''):
            err("Rotta '%s': nome non valido (lettere, numeri, . _ -, max 63)" % n)
        if n in names:
            err("Rotta '%s': nome duplicato" % n)
        names.add(n)
        d = parse_route_dest(r.get('destination'))
        if d is None:
            err("Rotta '%s': destinazione non valida '%s' (usa default oppure 10.1.0.0/16)" % (n, r.get('destination')))
        gw = (r.get('gateway') or '').strip()
        dev = (r.get('interface') or '').strip()
        if gw:
            try:
                ipaddress.IPv4Address(gw)
            except ValueError:
                err("Rotta '%s': gateway non valido '%s'" % (n, gw))
        if dev and not ROUTE_DEV_RE.match(dev):
            err("Rotta '%s': interfaccia non valida '%s'" % (n, dev))
        if not gw and not dev:
            err("Rotta '%s': indica almeno il gateway o l'interfaccia" % n)
        m = str(r.get('metric', '')).strip()
        if m != '' and not (m.isdigit() and int(m) <= 65535):
            err("Rotta '%s': metrica non valida '%s' (0-65535)" % (n, m))
        if d and not r.get('disabled'):
            k = (d, m or '-')
            if k in keys:
                err("Rotte '%s' e '%s': stessa destinazione e stessa metrica (usa metriche diverse per avere un backup)" % (keys[k], n))
            keys[k] = n
        if dev and dev not in zif and not dev.startswith(('lo',)):
            W.append("Rotta '%s': l'interfaccia %s non appartiene a nessuna zona" % (n, dev))


def validate(cfg):
    """Controlli strutturali e di integrita' referenziale. -> (errors, warnings)"""
    E, W = [], []

    def err(m):
        E.append(m)

    st = cfg.get('settings', {})
    zones = cfg.get('zones', [])

    validate_routes(cfg, err, W)

    # zone
    zn, ifs = set(), {}
    for z in zones:
        n = z.get('name', '')
        if not ZONE_RE.match(n) or n.lower() in ('any', 'default'):
            err("Zone '%s': nome non valido o riservato (lettere, numeri, _ -, max 31; 'any' e' riservato)" % n)
        if n in zn:
            err("Zone '%s': nome duplicato" % n)
        zn.add(n)
        for i in z.get('interfaces', []):
            if not IFACE_RE.match(i):
                err("Zone '%s': interfaccia non valida '%s'" % (n, i))
            if i in ifs and ifs[i] != n:
                err("Interfaccia '%s' assegnata a due zone (%s, %s)" % (i, ifs[i], n))
            ifs[i] = n
        if not z.get('interfaces'):
            W.append("Zone '%s' senza interfacce: le sue regole non hanno effetto" % n)
        mg = z.get('mgmt', {})
        if not isinstance(mg, dict):
            err("Zone '%s': mgmt non valido" % n)

    # indirizzi + gruppi (stesso namespace)
    names = set()
    for a in cfg.get('addresses', []):
        n = a.get('name', '')
        if not NAME_RE.match(n):
            err("Address '%s': nome non valido" % n)
        if n in names or n == 'any':
            err("Address/Group '%s': nome duplicato o riservato" % n)
        names.add(n)
        try:
            if a.get('type') == 'ip-netmask':
                if not _is_ip_net(a.get('value', '')):
                    raise ValueError("indirizzo/rete non valido")
            elif a.get('type') == 'ip-range':
                _parse_range(a.get('value', ''))
            else:
                raise ValueError("tipo sconosciuto")
        except Exception as e:
            err("Address '%s': %s (%s)" % (n, e, a.get('value')))
    for g in cfg.get('address_groups', []):
        n = g.get('name', '')
        if not NAME_RE.match(n):
            err("Address group '%s': nome non valido" % n)
        if n in names or n == 'any':
            err("Address/Group '%s': nome duplicato o riservato" % n)
        names.add(n)
    for g in cfg.get('address_groups', []):
        for m in g.get('members', []):
            if m not in names:
                err("Address group '%s': membro inesistente '%s'" % (g['name'], m))
            if m == g['name']:
                err("Address group '%s': contiene se stesso" % m)
        try:
            resolve_addresses(cfg, [g['name']])
        except ValueError as e:
            err(str(e))
    addr_names = names

    # servizi + gruppi
    names = set()
    for s in cfg.get('services', []):
        n = s.get('name', '')
        if not NAME_RE.match(n):
            err("Service '%s': nome non valido" % n)
        if n in names or n == 'any':
            err("Service/Group '%s': nome duplicato o riservato" % n)
        names.add(n)
        p = s.get('protocol')
        try:
            if p in ('tcp', 'udp'):
                parse_ports(s.get('dport', ''))
                parse_ports(s.get('sport', ''))
            elif p == 'icmp':
                t = (s.get('icmp_type') or '').strip()
                if not icmp_ok(t):
                    raise ValueError("icmp-type non valido (es. echo-request, echo-reply, destination-unreachable, oppure 8/0)")
            elif p == 'other':
                if not proto_ok(s.get('proto', '')):
                    raise ValueError("protocollo IP non valido (nome noto come gre/esp/vrrp/ospf oppure numero 0-255)")
            else:
                raise ValueError("protocollo sconosciuto")
        except ValueError as e:
            err("Service '%s': %s" % (n, e))
    for g in cfg.get('service_groups', []):
        n = g.get('name', '')
        if not NAME_RE.match(n):
            err("Service group '%s': nome non valido" % n)
        if n in names or n == 'any':
            err("Service/Group '%s': nome duplicato o riservato" % n)
        names.add(n)
    for g in cfg.get('service_groups', []):
        for m in g.get('members', []):
            if m not in names:
                err("Service group '%s': membro inesistente '%s'" % (g['name'], m))
        try:
            resolve_services(cfg, [g['name']])
        except ValueError as e:
            err(str(e))
    svc_names = names

    # regole
    rn, rid = set(), set()
    for r in cfg.get('rules', []):
        n = r.get('name', '')
        if not NAME_RE.match(n):
            err("Rule '%s': nome non valido" % n)
        if n in rn:
            err("Rule '%s': nome duplicato" % n)
        rn.add(n)
        if r.get('id') in rid:
            err("Rule '%s': id duplicato" % n)
        rid.add(r.get('id'))
        if r.get('action') not in ACTIONS:
            err("Rule '%s': action non valida" % n)
        if r.get('type', 'universal') not in RULE_TYPES:
            err("Rule '%s': tipo non valido" % n)
        for key, valid, label in (('from', zn, 'zone'), ('to', zn, 'zone'),
                                  ('source', addr_names, 'indirizzo'),
                                  ('destination', addr_names, 'indirizzo'),
                                  ('service', svc_names, 'servizio')):
            v = r.get(key) or []
            if not v:
                err("Rule '%s': campo '%s' vuoto (usa any)" % (n, key))
            if 'any' in v and len(v) > 1:
                err("Rule '%s': '%s' contiene any insieme ad altri valori" % (n, key))
            for x in v:
                if x != 'any' and x not in valid:
                    err("Rule '%s': %s '%s' inesistente" % (n, label, x))

    # nat
    nn, nid = set(), set()
    for r in cfg.get('nat_rules', []):
        n = r.get('name', '')
        if not NAME_RE.match(n):
            err("NAT rule '%s': nome non valido" % n)
        if n in nn:
            err("NAT rule '%s': nome duplicato" % n)
        nn.add(n)
        if r.get('id') in nid:
            err("NAT rule '%s': id duplicato" % n)
        nid.add(r.get('id'))
        for key, valid, label in (('from', zn, 'zone'), ('to', zn, 'zone'),
                                  ('source', addr_names, 'indirizzo'),
                                  ('destination', addr_names, 'indirizzo'),
                                  ('service', svc_names, 'servizio')):
            v = r.get(key) or []
            if not v:
                err("NAT rule '%s': campo '%s' vuoto (usa any)" % (n, key))
            if 'any' in v and len(v) > 1:
                err("NAT rule '%s': '%s' contiene any insieme ad altri valori" % (n, key))
            for x in v:
                if x != 'any' and x not in valid:
                    err("NAT rule '%s': %s '%s' inesistente" % (n, label, x))
        stt = r.get('src_trans') or {"type": "none"}
        dtt = r.get('dst_trans') or {"type": "none"}
        if stt.get('type') not in NAT_SRC_TYPES:
            err("NAT rule '%s': tipo di source translation non valido" % n)
        if dtt.get('type') not in NAT_DST_TYPES:
            err("NAT rule '%s': tipo di destination translation non valido" % n)
        if stt.get('type') == 'none' and dtt.get('type') == 'none' or stt.get('type') not in (None, 'none'):
            if r.get('from') != ['any']:
                err("NAT rule '%s': la zona di ingresso non e' riconoscibile in POSTROUTING: Source Zone deve essere 'any' "
                    "(limita con Source Address)" % n)
        if stt.get('type') in ('dynamic-ip-and-port', 'static-ip'):
            t = str(stt.get('translated', '')).strip()
            if stt['type'] == 'dynamic-ip-and-port' and t == 'interface':
                if r.get('to') in (None, [], ['any']):
                    err("NAT rule '%s': 'interface' richiede una Destination Zone precisa" % n)
            else:
                try:
                    _nat_addr(t, stt['type'])
                except ValueError as e:
                    err("NAT rule '%s': traduzione source: %s" % (n, e))
        if dtt.get('type') == 'static':
            try:
                ipaddress.IPv4Address(str(dtt.get('address', '')).strip())
            except Exception:
                err("NAT rule '%s': destination translation: indirizzo non valido" % n)
            pt = str(dtt.get('port', '') or '').strip()
            if pt:
                try:
                    pl = parse_ports(pt)
                    if len(pl) != 1 or ':' in pl[0]:
                        raise ValueError("una sola porta")
                except ValueError as e:
                    err("NAT rule '%s': destination translation: porta non valida (%s)" % (n, e))
                try:
                    sv = resolve_services(cfg, r.get('service') or ['any'])
                    if sv is None or any(x['protocol'] not in ('tcp', 'udp') for x in sv):
                        err("NAT rule '%s': con la porta tradotta il Service deve essere solo tcp/udp" % n)
                except ValueError:
                    pass
            if r.get('to') != ['any']:
                err("NAT rule '%s': la zona di destinazione non e' riconoscibile in PREROUTING: Destination Zone deve essere 'any'" % n)
    # settings
    for k, lo, hi, what in (('log_days', 2, 90, 'giorni di log'), ('log_max_mb', 100, 10240, 'spazio massimo log in MB')):
        v = st.get(k)
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            err("Settings: %s: inserire un numero tra %d e %d" % (what, lo, hi))
    if not isinstance(st.get('log_store', True), bool):
        err("Settings: salva i log su disco: valore non valido")
    for k in ('intrazone_action', 'interzone_action'):
        if st.get(k) not in ('allow', 'drop'):
            err("Settings: %s deve essere allow o drop" % k)
    for a in st.get('mgmt_sources', []):
        if a not in addr_names:
            err("Settings: mgmt source '%s' inesistente" % a)
    for z in zones:
        for a in (z.get('mgmt', {}) or {}).get('sources', []):
            if a not in addr_names:
                err("Zone '%s': mgmt source '%s' inesistente" % (z['name'], a))
    for i, a in enumerate(st.get('system_accepts', [])):
        try:
            _system_accept_rule(a)
        except ValueError as e:
            err("System accept #%d: %s" % (i + 1, e))
    for p in st.get('peers', []):
        if not HOST_RE.match(p.get('host', '')) or not re.match(r'^[a-z_][a-z0-9_-]*\Z', p.get('user', 'root')):
            err("Peer '%s': host/utente non validi" % p.get('name'))
        if not (1 <= int(p.get('port', 22) or 22) <= 65535):
            err("Peer '%s': porta non valida" % p.get('name'))
    validate_cluster(cfg, err, W)
    validate_management(cfg, err, W)
    for key in ('raw_input', 'raw_forward', 'raw_nat'):
        try:
            _raw_lines(st.get(key, ''))
        except ValueError as e:
            err("Settings %s: %s" % (key, e))

    return E, W


def check_commit(cfg, env):
    """Controlli in piu' prima di applicare: anti-lockout + generabilita'. -> (errors, warnings)"""
    E, W = validate(cfg)
    if E:
        return E, W
    st = cfg['settings']
    rows = [e for e in st.get('management', []) if not e.get('disabled')]
    gui_ok = any(e.get('gui') for e in rows) or bool(st.get('mgmt_sources')) or any((z.get('mgmt') or {}).get('gui') and z.get('interfaces') for z in cfg['zones'])
    ssh_ok = any(e.get('ssh') for e in rows) or bool(st.get('mgmt_sources')) or any((z.get('mgmt') or {}).get('ssh') and z.get('interfaces') for z in cfg['zones'])
    if not gui_ok:
        E.append("ANTI-LOCKOUT: nessun accesso alla GUI (porta %s): aggiungi una riga con HTTPS in Device > Management" % env.get('gui_port'))
    if not ssh_ok:
        E.append("ANTI-LOCKOUT: nessun accesso SSH al firewall: aggiungi una riga con SSH in Device > Management")
    try:
        text, sets = build(cfg, env)
        if sets and not env.get('ipset_available', True):
            E.append("Il ruleset usa ipset ma il comando 'ipset' non e' installato (dnf install ipset) "
                     "oppure disattiva 'Usa ipset' in Device > Setup")
    except ValueError as e:
        E.append(str(e))
    return E, W


# ----------------------------------------------------------------------------
# generatore
# ----------------------------------------------------------------------------

def _raw_lines(text):
    out = []
    for ln in (text or '').splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        if ln.startswith('*') or ln.upper() == 'COMMIT' or re.match(r'^-[FXPZ](\s|$)', ln):
            raise ValueError("riga non ammessa: %s" % ln)
        if re.match(r'^(:OUTPUT\b|-[A-Za-z]\s+OUTPUT\b)', ln):
            raise ValueError("la chain OUTPUT e' sempre ACCEPT: non sono ammesse regole in uscita: %s" % ln)
        if not (ln.startswith(':') or ln.startswith('-A ')):
            raise ValueError("ammesse solo righe ':CATENA - [0:0]' e '-A ...': %s" % ln)
        out.append(ln)
    return out


def _nat_addr(t, kind):
    """Indirizzo tradotto: ip | ip-ip (solo dynamic) | CIDR (solo static, NETMAP)."""
    if re.fullmatch(r'\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+', t):
        if kind != 'dynamic-ip-and-port':
            raise ValueError("il range e' ammesso solo con dynamic-ip-and-port")
        return _parse_range(t)
    if '/' in t:
        if kind != 'static-ip':
            raise ValueError("la rete e' ammessa solo con static-ip (NETMAP 1:1)")
        n = ipaddress.IPv4Network(t, strict=True)
        return str(n)
    return str(ipaddress.IPv4Address(t))


def _system_accept_rule(a):
    parts = []
    iface = (a.get('iface') or '').strip()
    if iface:
        if not IFACE_RE.match(iface):
            raise ValueError("interfaccia non valida")
        parts.append('-i %s' % iface)
    src = (a.get('source') or '').strip()
    if src:
        if not _is_ip_net(src):
            raise ValueError("source non valida")
        parts.append('-s %s' % _norm_net(src))
    proto = (a.get('proto') or 'all').strip().lower()
    if proto in ('tcp', 'udp'):
        parts.append('-p %s' % proto)
        ports = parse_ports(a.get('dport', ''))
        if ports:
            parts.append(_port_frags(ports, 'dport')[0])
            if len(ports) > 7:
                raise ValueError("max 7 porte per riga")
    elif proto == 'icmp':
        parts.append('-p icmp')
    elif proto != 'all':
        if not PROTO_RE.match(proto):
            raise ValueError("protocollo non valido")
        parts.append('-p %s' % proto)
    if not parts:
        raise ValueError("regola vuota (accetterebbe tutto)")
    return ' '.join(parts)


def _target(action, proto=''):
    if action == 'allow':
        return '-j ACCEPT'
    if action == 'drop':
        return '-j DROP'
    if proto == 'tcp':
        return '-j REJECT --reject-with tcp-reset'
    return '-j REJECT --reject-with icmp-port-unreachable'


def build(cfg, env):
    """-> (testo iptables-restore, {nome_set: [cidr]})"""
    st = cfg['settings']
    ctx = _Ctx(bool(st.get('use_ipset', True)))
    zones = cfg['zones']
    zmap = {z['name']: z for z in zones}
    gui = int(env.get('gui_port', 8443))
    ssh = int(st.get('ssh_port', 22))
    cn = zone_chain_names(zones)
    log_all = st.get('log_all', True)     # registra ogni connessione, anche se la regola non ha la spunta Log

    def log(prefix):
        # NFLOG: il pacchetto va direttamente a pafw-logd (niente log del kernel, niente rate-limit)
        return '-j NFLOG --nflog-group %d --nflog-prefix "%s "' % (NFLOG_GROUP, prefix)

    chains = {}   # nome -> [righe]
    pairs = [(s['name'], d['name']) for s in zones for d in zones
             if s.get('interfaces') and d.get('interfaces')]
    pairset = set(pairs)
    for p in pairs:
        chains[cn[p]] = []

    total = 0

    def rule_lines(r, chname):
        """Righe iptables di una regola dentro la catena chname (espansione di liste indirizzi/servizi)."""
        nonlocal total
        out = []
        sfr = _addr_frags(resolve_addresses(cfg, r['source']), 'src', ctx)
        dfr = _addr_frags(resolve_addresses(cfg, r['destination']), 'dst', ctx)
        vfr = _svc_frags(resolve_services(cfg, r['service']))
        for sf in sfr:
            for df in dfr:
                for vf, proto in vfr:
                    total += 1
                    if total > MAX_EXPANSION:
                        raise ValueError("Troppe regole generate (>%d): usa gruppi piu' piccoli" % MAX_EXPANSION)
                    match = ' '.join(x for x in (sf, df, vf) if x)
                    pre = '-A %s %s' % (chname, match) if match else '-A %s' % chname
                    if log_all or r.get('log'):
                        out.append('%s -m comment --comment "L:%s" %s' % (
                            pre, r['id'], log('PAFW %s %s' % (r['id'], r['action'][0].upper()))))
                    out.append('%s -m comment --comment "R:%s" %s' % (pre, r['id'], _target(r['action'], proto)))
        return out

    # Le regole consecutive che valgono per lo stesso insieme di coppie di zone formano un "segmento":
    # se le coppie sono piu' d'una (es. any -> any) il segmento e' una catena condivisa PF_S<n> richiamata da
    # ogni coppia, invece di duplicare ogni regola in ogni catena. L'ordine della policy resta identico.
    seg = {'pairs': None, 'rules': []}
    seg_n = [0]

    def flush():
        if not seg['rules']:
            return
        ps = [p for p in pairs if p in seg['pairs']]
        if len(ps) == 1:
            for r in seg['rules']:
                chains[cn[ps[0]]].extend(rule_lines(r, cn[ps[0]]))
        else:
            seg_n[0] += 1
            name = 'PF_S%d' % seg_n[0]
            chains[name] = []
            for r in seg['rules']:
                chains[name].extend(rule_lines(r, name))
            for p in ps:
                chains[cn[p]].append('-A %s -j %s' % (cn[p], name))
        seg['rules'] = []

    for r in cfg['rules']:
        if r.get('disabled'):
            continue
        rtype = r.get('type', 'universal')
        fz = [z['name'] for z in zones] if 'any' in r['from'] else r['from']
        tz = [z['name'] for z in zones] if 'any' in r['to'] else r['to']
        rp = frozenset((s, d) for s in fz for d in tz if (s, d) in pairset
                       and not (rtype == 'intrazone' and s != d) and not (rtype == 'interzone' and s == d))
        if not rp:
            continue
        if seg['pairs'] != rp:
            flush()
            seg['pairs'] = rp
        seg['rules'].append(r)
    flush()

    # default rules in coda a ogni catena
    for (s, d) in pairs:
        name = cn[(s, d)]
        intra = (s == d)
        act = st['intrazone_action'] if intra else st['interzone_action']
        do_log = log_all or (st.get('intrazone_log') if intra else st.get('interzone_log'))
        tag = 'intra' if intra else 'inter'
        if do_log:
            chains[name].append('-A %s -m comment --comment "DL:%s" %s' % (name, tag, log('PAFW def-%s' % tag)))
        chains[name].append('-A %s -m comment --comment "D:%s" %s' % (name, tag, _target(act)))

    # raw
    raw_in = _raw_lines(st.get('raw_input', ''))
    raw_fw = _raw_lines(st.get('raw_forward', ''))
    raw_chains = list(dict.fromkeys(l for l in raw_in + raw_fw if l.startswith(':')))
    raw_in = [l for l in raw_in if not l.startswith(':')]
    raw_fw = [l for l in raw_fw if not l.startswith(':')]

    out = ["# pafw %s - ruleset generato, NON modificare a mano" % VERSION,
           "*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]"]
    out += [':%s - [0:0]' % c for c in chains]
    out += [l for l in raw_chains]

    # INPUT
    out += ["-A INPUT -i lo -j ACCEPT"]
    cl = cluster_of(cfg)
    if cl:
        # zona HA: tra i nodi del cluster passa tutto (qualsiasi porta/protocollo), solo sulle interfacce della zona HA
        for itf in (ha_zone(cfg) or {}).get('interfaces', []):
            for n in cl['nodes']:
                out.append('-A INPUT -i %s -s %s/32 -m comment --comment "HA:%s" -j ACCEPT' % (itf, n['ip'], n['name']))
            out.append('-A INPUT -i %s -p igmp -m comment --comment "HA:igmp" -j ACCEPT' % itf)
    out += ["-A INPUT -m conntrack --ctstate INVALID -j DROP",
            "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]
    out += raw_in
    for a in st.get('system_accepts', []):
        c = (a.get('comment') or '').replace('"', '').strip()[:60]
        out.append('-A INPUT %s%s -j ACCEPT' % (_system_accept_rule(a), ' -m comment --comment "SYS:%s"' % c if c else ''))
    for e in st.get('management', []):
        if e.get('disabled'):
            continue
        srcs = _mgmt_sources(cfg, e)
        itf = e.get('iface') or ''
        for sf in (_addr_frags(srcs, 'src', ctx) if srcs else ['']):
            base = ' '.join(x for x in ('-A INPUT', '-i %s' % itf if itf else '', sf) if x)
            cm = '-m comment --comment "MGMT:%s"' % e['name']
            tcp = ([str(ssh)] if e.get('ssh') else []) + ([str(gui)] if e.get('gui') else [])
            for port in tcp:
                out.append('%s -p tcp --dport %s %s -j ACCEPT' % (base, port, cm))
            for proto in ('tcp', 'udp'):
                for port in parse_ports(str(e.get(proto + '_ports', '') or '')):
                    out.append('%s -p %s --dport %s %s -j ACCEPT' % (base, proto, port, cm))
            if e.get('ping'):
                out.append('%s -p icmp --icmp-type echo-request %s -j ACCEPT' % (base, cm))
    msrc = resolve_addresses(cfg, st.get('mgmt_sources', [])) if st.get('mgmt_sources') else []
    for f in (_addr_frags(msrc, 'src', ctx) if msrc else []):
        out.append('-A INPUT %s -p tcp -m multiport --dports %d,%d -m comment --comment "MGMT:permitted" -j ACCEPT' % (f, ssh, gui))
    for z in zones:
        mg = z.get('mgmt') or {}
        zs = resolve_addresses(cfg, mg.get('sources', [])) if mg.get('sources') else None
        for itf in z.get('interfaces', []):
            for sf in _addr_frags(zs, 'src', ctx):
                base = '-A INPUT -i %s %s' % (itf, sf) if sf else '-A INPUT -i %s' % itf
                if mg.get('ssh'):
                    out.append('%s -p tcp --dport %d -m comment --comment "MGMT:%s ssh" -j ACCEPT' % (base, ssh, z['name']))
                if mg.get('gui'):
                    out.append('%s -p tcp --dport %d -m comment --comment "MGMT:%s gui" -j ACCEPT' % (base, gui, z['name']))
                if mg.get('icmp'):
                    out.append('%s -p icmp --icmp-type echo-request -m comment --comment "MGMT:%s ping" -j ACCEPT' % (base, z['name']))
    out.append('-A INPUT -m comment --comment "DL:input" %s' % log('PAFW in-drop'))

    # FORWARD
    out += ["-A FORWARD -m conntrack --ctstate INVALID -j DROP",
            "-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]
    out += raw_fw
    for (s, d) in pairs:
        for si in zmap[s]['interfaces']:
            for di in zmap[d]['interfaces']:
                out.append('-A FORWARD -i %s -o %s -j %s' % (si, di, cn[(s, d)]))
    out.append('-A FORWARD -m comment --comment "DL:forward" %s' % log('PAFW fwd-nozone'))

    for c, lines in chains.items():
        out += lines
    out.append("COMMIT")
    if st.get('manage_nat'):
        out += _nat_section(cfg, ctx, total)
    return "\n".join(out) + "\n", ctx.sets


def _nat_section(cfg, ctx, total):
    st = cfg['settings']
    zmap = {z['name']: z for z in cfg['zones']}

    def ifaces(names, flag):
        if not names or 'any' in names:
            return ['']
        out = []
        for n in names:
            out += ['%s %s' % (flag, i) for i in zmap[n]['interfaces']]
        return out

    raw = _raw_lines(st.get('raw_nat', ''))
    pre, post = [], []
    for r in cfg.get('nat_rules', []):
        if r.get('disabled'):
            continue
        stt = r.get('src_trans') or {"type": "none"}
        dtt = r.get('dst_trans') or {"type": "none"}
        sfr = _addr_frags(resolve_addresses(cfg, r['source']), 'src', ctx)
        dfr = _addr_frags(resolve_addresses(cfg, r['destination']), 'dst', ctx)
        vfr = _svc_frags(resolve_services(cfg, r['service']))
        cm = '-m comment --comment "N:%s"' % r['id']
        do_post = stt.get('type', 'none') != 'none' or dtt.get('type', 'none') == 'none'
        do_pre = dtt.get('type') == 'static'
        if do_post:
            if stt.get('type', 'none') == 'none':
                tgt = '-j ACCEPT'
            elif stt['type'] == 'dynamic-ip-and-port':
                t = str(stt['translated']).strip()
                tgt = '-j MASQUERADE' if t == 'interface' else '-j SNAT --to-source %s' % _nat_addr(t, stt['type'])
            else:
                t = _nat_addr(str(stt['translated']).strip(), 'static-ip')
                tgt = '-j NETMAP --to %s' % t if '/' in t else '-j SNAT --to-source %s' % t
            for o in ifaces(r['to'], '-o'):
                for sf in sfr:
                    for df in dfr:
                        for vf, _p in vfr:
                            total += 1
                            if total > MAX_EXPANSION:
                                raise ValueError("Troppe regole generate (>%d): usa gruppi piu' piccoli" % MAX_EXPANSION)
                            post.append('-A POSTROUTING %s %s' % (' '.join(x for x in (o, sf, df, vf) if x), '%s %s' % (cm, tgt)))
        if do_pre:
            to = str(dtt['address']).strip() + (':%s' % str(dtt['port']).strip() if str(dtt.get('port', '') or '').strip() else '')
            for i in ifaces(r['from'], '-i'):
                for sf in sfr:
                    for df in dfr:
                        for vf, _p in vfr:
                            total += 1
                            if total > MAX_EXPANSION:
                                raise ValueError("Troppe regole generate (>%d): usa gruppi piu' piccoli" % MAX_EXPANSION)
                            pre.append('-A PREROUTING %s %s' % (' '.join(x for x in (i, sf, df, vf) if x), '%s -j DNAT --to-destination %s' % (cm, to)))
    out = ["*nat", ":PREROUTING ACCEPT [0:0]", ":INPUT ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]"]
    out += [l for l in raw if l.startswith(':')]
    out += [l for l in raw if not l.startswith(':')]
    out += pre + post + ["COMMIT"]
    return out


def generate(cfg, env):
    return build(cfg, env)[0]


def generate_sets(cfg, env):
    return sets_text(build(cfg, env)[1])


# ----------------------------------------------------------------------------
# parsing iptables-save
# ----------------------------------------------------------------------------

def parse_save(text):
    """-> {'tables': {tab: {'chains': {name: {policy,pkts,bytes,rules:[{n,text,pkts,bytes,rid}]}}}}}"""
    tables, cur = {}, None
    cmt = re.compile(r'--comment "?([A-Za-z]{1,2}):([A-Za-z0-9_-]+)')
    for line in text.splitlines():
        line = line.rstrip()
        if line.startswith('*'):
            cur = line[1:].strip()
            tables[cur] = {'chains': {}}
        elif line.startswith(':') and cur:
            m = re.match(r':(\S+) (\S+) \[(\d+):(\d+)\]', line)
            if m:
                tables[cur]['chains'][m.group(1)] = {'policy': m.group(2), 'pkts': int(m.group(3)),
                                                      'bytes': int(m.group(4)), 'rules': []}
        elif cur and (line.startswith('-A ') or line.startswith('[')):
            m = re.match(r'^(?:\[(\d+):(\d+)\] )?-A (\S+) ?(.*)$', line)
            if not m:
                continue
            ch = tables[cur]['chains'].setdefault(m.group(3), {'policy': '-', 'pkts': 0, 'bytes': 0, 'rules': []})
            c = cmt.search(m.group(4))
            ch['rules'].append({'n': len(ch['rules']) + 1, 'text': m.group(4),
                                'pkts': int(m.group(1) or 0), 'bytes': int(m.group(2) or 0),
                                'tag': c.group(1) if c else '', 'rid': c.group(2) if c else ''})
    return {'tables': tables}


def rule_hits(text):
    """Contatori per id regola (azioni R:, NAT N:, default D: come 'default-intra'/'default-inter'). -> {rid: {pkts, bytes}}"""
    hits = {}
    p = parse_save(text)
    for tab in p['tables'].values():
        for ch in tab['chains'].values():
            for r in ch['rules']:
                key = r['rid'] if r['tag'] in ('R', 'N') else ('default-' + r['rid'] if r['tag'] == 'D' else None)
                if key:
                    h = hits.setdefault(key, {'pkts': 0, 'bytes': 0})
                    h['pkts'] += r['pkts']
                    h['bytes'] += r['bytes']
    return hits


def normalize_save(text):
    """Rimuove commenti, contatori e ordina le dichiarazioni di catena (per tabella): per rilevare drift."""
    tabs, cur = [], None
    for line in text.splitlines():
        line = line.rstrip()
        if not line or line.startswith('#'):
            continue
        line = re.sub(r'^\[\d+:\d+\] ', '', line)
        line = re.sub(r'^(:\S+ \S+) \[\d+:\d+\]$', r'\1 [0:0]', line)
        if line.startswith('*'):
            cur = [line, [], []]
            tabs.append(cur)
        elif cur is not None:
            (cur[1] if line.startswith(':') else cur[2]).append(line)
    out = []
    for t in tabs:
        out += [t[0]] + sorted(t[1]) + t[2]
    return "\n".join(out) + "\n" if out else ""


def unified_diff(a, b, na='a', nb='b'):
    return "".join(difflib.unified_diff(a.splitlines(True), b.splitlines(True), na, nb, n=2))


def cfg_json(cfg):
    return json.dumps(cfg, indent=1, ensure_ascii=False, sort_keys=False) + "\n"


# ----------------------------------------------------------------------------
# rinomina oggetti (aggiorna tutti i riferimenti)
# ----------------------------------------------------------------------------

def rename_object(cfg, kind, old, new):
    """kind: address (indirizzi e gruppi) | service (servizi e gruppi) | zone | rule | nat_rule. -> n. riferimenti aggiornati"""
    if kind in ('zone', 'zones') and old == HA_ZONE and cluster_of(cfg):
        raise ValueError("La zona HA non puo' essere rinominata")
    new = (new or '').strip()
    if kind not in ('address', 'service', 'zone', 'rule', 'nat_rule'):
        raise ValueError("tipo di oggetto sconosciuto")
    if not old or old == new:
        raise ValueError("nome nuovo uguale a quello attuale" if old else "nome attuale mancante")
    if kind == 'zone':
        if not ZONE_RE.match(new) or new.lower() in ('any', 'default'):
            raise ValueError("nome zona non valido (lettere, numeri, _ -, max 31)")
    elif not NAME_RE.match(new):
        raise ValueError("nome non valido")
    if new == 'any':
        raise ValueError("'any' e' riservato")
    sect = {'address': ('addresses', 'address_groups'), 'service': ('services', 'service_groups'),
            'zone': ('zones',), 'rule': ('rules',), 'nat_rule': ('nat_rules',)}.get(kind)
    if not sect:
        raise ValueError("tipo oggetto sconosciuto")
    items = [x for k in sect for x in cfg.get(k, [])]
    if new in [x['name'] for x in items]:
        raise ValueError("esiste gia' un oggetto chiamato '%s'" % new)
    target = [x for x in items if x['name'] == old]
    if not target:
        raise ValueError("oggetto inesistente: %s" % old)
    target[0]['name'] = new
    n = 0

    def sub(lst):
        nonlocal n
        for i, v in enumerate(lst):
            if v == old:
                lst[i] = new
                n += 1

    if kind == 'address':
        for g in cfg['address_groups']:
            sub(g['members'])
        for r in cfg['rules'] + cfg.get('nat_rules', []):
            sub(r['source'])
            sub(r['destination'])
        sub(cfg['settings'].get('mgmt_sources', []))
        for z in cfg['zones']:
            sub((z.get('mgmt') or {}).get('sources', []))
    elif kind == 'service':
        for g in cfg['service_groups']:
            sub(g['members'])
        for r in cfg['rules'] + cfg.get('nat_rules', []):
            sub(r['service'])
    elif kind == 'zone':
        for r in cfg['rules'] + cfg.get('nat_rules', []):
            sub(r['from'])
            sub(r['to'])
    return n


# ----------------------------------------------------------------------------
# differenze tra due configurazioni (per la finestra di commit)
# ----------------------------------------------------------------------------

_SECTION_LABEL = {'zones': 'Zone', 'addresses': 'Address', 'address_groups': 'Address group', 'services': 'Service',
                  'service_groups': 'Service group', 'rules': 'Security rule', 'nat_rules': 'NAT rule', 'routes': 'Static route'}


def _fmt(v):
    if isinstance(v, list):
        return ', '.join(str(x) for x in v) or '(vuoto)'
    if isinstance(v, dict):
        return ', '.join('%s=%s' % (k, _fmt(x)) for k, x in v.items() if x not in ('', None, [], False)) or '(vuoto)'
    if v in ('', None):
        return '(vuoto)'
    if isinstance(v, bool):
        return 'si' if v else 'no'
    return str(v)


def _field_changes(a, b, skip=('id', 'import_src')):
    out = []
    for k in list(a) + [k for k in b if k not in a]:
        if k in skip:
            continue
        if a.get(k) != b.get(k):
            out.append("%s: %s -> %s" % (k, _fmt(a.get(k)), _fmt(b.get(k))))
    return out


def config_changes(old, new):
    """Elenco leggibile delle modifiche. -> [{'op': add|del|mod|move, 'section', 'name', 'detail'}]"""
    old = old or default_config()
    out = []
    for sec in ('zones', 'addresses', 'address_groups', 'services', 'service_groups', 'rules', 'nat_rules', 'routes'):
        key = 'id' if sec in ('rules', 'nat_rules') else 'name'
        o = {x[key]: (i, x) for i, x in enumerate(old.get(sec, []))}
        n = {x[key]: (i, x) for i, x in enumerate(new.get(sec, []))}
        lab = _SECTION_LABEL[sec]
        for k, (i, x) in n.items():
            if k not in o:
                out.append({'op': 'add', 'section': lab, 'name': x['name'], 'detail': ''})
            else:
                ch = _field_changes(o[k][1], x)
                if ch:
                    out.append({'op': 'mod', 'section': lab, 'name': x['name'], 'detail': '; '.join(ch)})
        for k, (i, x) in o.items():
            if k not in n:
                out.append({'op': 'del', 'section': lab, 'name': x['name'], 'detail': ''})
        if sec in ('rules', 'nat_rules'):
            ko = [x[key] for x in old.get(sec, []) if x[key] in n]
            kn = [x[key] for x in new.get(sec, []) if x[key] in o]
            if ko != kn:
                for pos, k in enumerate(kn):
                    if ko.index(k) != pos:
                        out.append({'op': 'move', 'section': lab, 'name': n[k][1]['name'],
                                    'detail': 'posizione %d -> %d' % (ko.index(k) + 1, pos + 1)})
    so, sn = old.get('settings', {}), new.get('settings', {})
    for k in sorted(set(so) | set(sn)):
        if so.get(k) != sn.get(k):
            out.append({'op': 'mod', 'section': 'Setup', 'name': {'gui_on_vip': 'GUI dal VIP', 'log_days': 'Giorni di log', 'log_max_mb': 'Spazio massimo log (MB)', 'log_all': 'Registra tutte le connessioni', 'log_store': 'Salva i log su disco', 'manage_nat': 'Tabella NAT gestita', 'use_ipset': 'Usa ipset', 'ssh_port': 'Porta SSH', 'hostname': 'Hostname'}.get(k, k), 'detail': '%s -> %s' % (_fmt(so.get(k)), _fmt(sn.get(k))) if k not in ('raw_input', 'raw_forward', 'raw_nat') else 'modificato'})
    return out
