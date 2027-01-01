"""
pafw importer - trasforma un firewall iptables esistente nel modello a zone/oggetti/regole.

Sorgenti ammesse:
  - output di `iptables-save` (tabelle filter e nat)
  - uno script con comandi `iptables ...` (-A/-I/-N/-P/-t), simulato in ordine

Cosa viene convertito
  FORWARD  -> Security rules (zona = interfaccia -i/-o; indirizzi e servizi diventano oggetti riutilizzati).
              Le catene utente richiamate (es. generate da Firewall Builder) vengono "spianate" in regole singole.
              LOG seguito da una regola con gli stessi criteri -> opzione log della regola.
              Regole con solo ESTABLISHED/RELATED o INVALID -> ignorate (le gestisce gia' pafw).
  INPUT    -> righe grezze (raw_input) senza modifiche: sono regole per il firewall stesso.
  NAT      -> NAT rules (MASQUERADE, SNAT, DNAT, NETMAP, ACCEPT = no-NAT) dove rappresentabili.
  Tutto cio' che non si traduce senza perdere significato finisce nelle righe grezze, elencato nel report.
"""
import copy
import ipaddress
import hashlib
import re
import shlex

import engine

BUILTIN = {
    'filter': ('INPUT', 'FORWARD', 'OUTPUT'),
    'nat': ('PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'),
    'mangle': ('PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING'),
    'raw': ('PREROUTING', 'OUTPUT'),
}
MAX_ITEMS = 600


class Unconv(Exception):
    pass


class Skip(Exception):
    pass


class Dead(Exception):
    pass


class StopChain(Exception):
    pass


# ----------------------------------------------------------------------------
# lettura dell'input
# ----------------------------------------------------------------------------

def _empty_tables():
    return {t: {c: {'policy': 'ACCEPT', 'rules': []} for c in chains} for t, chains in BUILTIN.items()}


def _tokens(s):
    try:
        return shlex.split(s, comments=False)
    except ValueError:
        return None


def parse_save(text):
    tabs, cur, warns = _empty_tables(), None, []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        if ln.startswith('*'):
            cur = tabs.setdefault(ln[1:].strip(), {})
        elif ln == 'COMMIT':
            cur = None
        elif ln.startswith(':') and cur is not None:
            m = re.match(r':(\S+)\s+(\S+)', ln)
            if m:
                cur.setdefault(m.group(1), {'policy': 'ACCEPT', 'rules': []})['policy'] = m.group(2)
        elif cur is not None:
            m = re.match(r'^(?:\[\d+:\d+\]\s+)?-A\s+(\S+)\s*(.*)$', ln)
            if m:
                tk = _tokens(m.group(2))
                if tk is None:
                    warns.append("riga non leggibile: %s" % ln[:120])
                    continue
                cur.setdefault(m.group(1), {'policy': '-', 'rules': []})['rules'].append({'tokens': tk, 'text': m.group(2)})
    return tabs, warns


def _q(tok):
    """Quoting accettato da iptables-restore (solo doppi apici)."""
    if re.fullmatch(r'[A-Za-z0-9_@%+=:,./!-]+', tok):
        return tok
    return '"' + tok.replace('\\', '\\\\').replace('"', '\\"') + '"'


IPT_CMD = re.compile(r'^(?:sudo\s+)?(?:/\S*/)?(?:iptables|\$IPTABLES|\$\{IPTABLES\}|\$IPT)\s+(.*)$')


def parse_script(text):
    tabs, warns = _empty_tables(), []
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith('#'):
            continue
        m = IPT_CMD.match(ln)
        if not m:
            continue
        rest = re.sub(r'\s+#.*$', '', m.group(1))
        tk = _tokens(rest)
        if not tk:
            warns.append("riga %d non leggibile: %s" % (n, ln[:100]))
            continue
        table = 'filter'
        if '-t' in tk:
            i = tk.index('-t')
            table = tk[i + 1]
            tk = tk[:i] + tk[i + 2:]
        t = tabs.setdefault(table, {})
        cmd = tk[0]
        try:
            if cmd == '-N':
                t.setdefault(tk[1], {'policy': '-', 'rules': []})
            elif cmd == '-P':
                t.setdefault(tk[1], {'policy': '-', 'rules': []})['policy'] = tk[2]
            elif cmd in ('-A', '-I'):
                ch = t.setdefault(tk[1], {'policy': '-', 'rules': []})
                body, pos = tk[2:], None
                if cmd == '-I' and body and body[0].isdigit():
                    pos, body = int(body[0]) - 1, body[1:]
                r = {'tokens': body, 'text': ' '.join(_q(x) for x in body)}
                if cmd == '-A':
                    ch['rules'].append(r)
                else:
                    ch['rules'].insert(pos or 0, r)
            elif cmd == '-F':
                for c in ([tk[1]] if len(tk) > 1 else list(t)):
                    if c in t:
                        t[c]['rules'] = []
            elif cmd == '-X':
                pass
            else:
                warns.append("riga %d: comando %s non simulato: %s" % (n, cmd, ln[:100]))
        except IndexError:
            warns.append("riga %d incompleta: %s" % (n, ln[:100]))
    return tabs, warns


def parse_input(text):
    if re.search(r'^\*(filter|nat)\s*$', text, re.M) and re.search(r'^COMMIT\s*$', text, re.M):
        return parse_save(text)
    return parse_script(text)


# ----------------------------------------------------------------------------
# lettura di una regola
# ----------------------------------------------------------------------------

TARGET_OPTS_1 = {'--nflog-group', '--nflog-prefix', '--nflog-size', '--nflog-threshold', '--log-prefix', '--log-level', '--log-tcp-sequence', '--reject-with', '--to-source', '--to', '--to-destination',
                 '--to-ports', '--log-uid', '--log-ip-options', '--log-tcp-options', '--random', '--persistent', '--to-port'}
TARGET_NOVAL = {'--log-ip-options', '--log-tcp-options', '--log-tcp-sequence', '--log-uid', '--random', '--persistent', '--fully-random'}
KNOWN_MODS = {'tcp', 'udp', 'icmp', 'multiport', 'comment', 'state', 'conntrack', 'iprange', 'limit'}


def _addr_list(v):
    out = []
    for part in v.split(','):
        part = part.strip()
        if '/' in part:
            a, _, mask = part.partition('/')
            net = ipaddress.IPv4Network('%s/%s' % (a, mask), strict=False)
        else:
            net = ipaddress.IPv4Network(part + '/32')
        out.append(('net', engine._norm_net(str(net))))
    return out


def parse_rule(tokens):
    m = {'iif': None, 'oif': None, 'src': None, 'dst': None, 'proto': None, 'sport': None, 'dport': None,
         'icmp': None, 'states': None, 'comment': '', 'target': None, 'topts': {}, 'bad': [], 'limit': False}
    i, n, neg, mod = 0, len(tokens), False, None
    try:
        while i < n:
            t = tokens[i]
            if t == '!':
                neg = True
                i += 1
                continue
            val = tokens[i + 1] if i + 1 < n else None
            consumed = 2
            if t in ('-i', '--in-interface'):
                m['iif'] = val
            elif t in ('-o', '--out-interface'):
                m['oif'] = val
            elif t in ('-s', '--source', '--src'):
                m['src'] = (m['src'] or []) + _addr_list(val)
            elif t in ('-d', '--destination', '--dst'):
                m['dst'] = (m['dst'] or []) + _addr_list(val)
            elif t in ('-p', '--protocol'):
                m['proto'] = None if val.lower() == 'all' else val.lower()
            elif t in ('-m', '--match'):
                mod = val
                if val not in KNOWN_MODS:
                    m['bad'].append("modulo -m %s" % val)
            elif t in ('--dport', '--destination-port'):
                m['dport'] = val
            elif t in ('--sport', '--source-port'):
                m['sport'] = val
            elif t in ('--dports', '--destination-ports'):
                m['dport'] = val
            elif t in ('--sports', '--source-ports'):
                m['sport'] = val
            elif t == '--ports':
                m['bad'].append("multiport --ports")
            elif t == '--icmp-type':
                m['icmp'] = val
            elif t in ('--state', '--ctstate'):
                m['states'] = set(val.upper().split(','))
            elif t == '--comment':
                m['comment'] = val
            elif t in ('--src-range', '--dst-range'):
                a, b = val.split('-', 1)
                item = ('range', engine._parse_range('%s-%s' % (a, b)))
                k = 'src' if t == '--src-range' else 'dst'
                m[k] = (m[k] or []) + [item]
            elif t in ('--limit', '--limit-burst'):
                m['limit'] = True
            elif t in ('-j', '--jump'):
                m['target'] = 'LOG' if val == 'NFLOG' else val
            elif t in ('-g', '--goto'):
                m['bad'].append("goto")
            elif t in TARGET_OPTS_1 and m['target']:
                if t in TARGET_NOVAL:
                    consumed = 1
                else:
                    m['topts'][t] = val
            elif t.startswith('-'):
                m['bad'].append("opzione %s" % t)
                if val is not None and not val.startswith('-'):
                    consumed = 2
                else:
                    consumed = 1
            else:
                m['bad'].append("token %s" % t)
                consumed = 1
            if neg and t not in ('-m', '--match', '-j', '--jump'):
                m['bad'].append("negazione (!)")
            neg = False
            i += consumed
    except (IndexError, ValueError, AttributeError) as e:
        m['bad'].append("riga non interpretabile (%s)" % e)
    if m['limit'] and m['target'] != 'LOG':
        m['bad'].append("limit")
    if m['target'] is None:
        m['bad'].append("nessun target (-j)")
    if (m['dport'] or m['sport']) and m['proto'] not in ('tcp', 'udp'):
        m['bad'].append("porte senza tcp/udp")
    if m['icmp'] and m['proto'] != 'icmp':
        m['bad'].append("icmp-type senza -p icmp")
    return m


def _ports(v):
    """'80,443,8000:8010' -> ['80','443','8000:8010'] (forma canonica di engine.parse_ports)"""
    try:
        return engine.parse_ports((v or '').replace(':', '-'))
    except ValueError as e:
        raise Unconv("porta non valida (%s)" % e)


def _pname(pl):
    return '_'.join(p.replace(':', '-') for p in pl) or 'any'


def _pval(pl):
    return ', '.join(p.replace(':', '-') for p in pl)


def _is_empty(match):
    return all(match[k] is None for k in ('iif', 'oif', 'src', 'dst', 'svc'))


def _match_key(match):
    def f(v):
        return None if v is None else tuple(sorted(v)) if isinstance(v, list) else v
    return (match['iif'], match['oif'], f(match['src']), f(match['dst']), match['svc'])


def _net_isect(a, b):
    x, y = ipaddress.IPv4Network(a), ipaddress.IPv4Network(b)
    if x.subnet_of(y):
        return a
    if y.subnet_of(x):
        return b
    return None


def _merge_addr(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if sorted(a) == sorted(b):
        return a
    out = []
    for ka, va in a:
        for kb, vb in b:
            if ka != 'net' or kb != 'net':
                raise Unconv("intersezione tra range di indirizzi")
            r = _net_isect(va, vb)
            if r and ('net', r) not in out:
                out.append(('net', r))
    if not out:
        raise Dead()
    return out


def _merge(a, b):
    out = {}
    for k in ('iif', 'oif'):
        if a[k] and b[k] and a[k] != b[k]:
            raise Dead()
        out[k] = a[k] or b[k]
    out['src'] = _merge_addr(a['src'], b['src'])
    out['dst'] = _merge_addr(a['dst'], b['dst'])
    if a['svc'] is None or b['svc'] is None or a['svc'] == b['svc']:
        out['svc'] = a['svc'] or b['svc']
    elif a['svc'][0] != b['svc'][0]:
        raise Dead()
    else:
        raise Unconv("intersezione tra servizi diversi")
    return out


EMPTY = {'iif': None, 'oif': None, 'src': None, 'dst': None, 'svc': None}


# ----------------------------------------------------------------------------
# importer
# ----------------------------------------------------------------------------

class Importer:
    def __init__(self, cfg, tables, create_zones=True, known_ifaces=()):
        self.cfg = cfg
        self.t = tables
        self.create_zones = create_zones
        self.known_ifaces = [i for i in known_ifaces if i and i != 'lo']
        self.items, self.warnings = [], []
        self.stats = {'forward_rules': 0, 'forward_converted': 0, 'forward_skipped': 0, 'forward_raw': 0,
                      'input_raw': 0, 'nat_converted': 0, 'nat_raw': 0, 'zones_new': 0, 'addresses_new': 0, 'services_new': 0}
        self.raw_decl, self.raw_forward, self.raw_input, self.raw_nat = [], [], [], []
        self.raw_done = set()
        self.input_sources = []
        self.new_rules, self.new_nat = [], []

    # --- report
    def item(self, level, where, text, note=''):
        if len(self.items) < MAX_ITEMS:
            self.items.append({'level': level, 'where': where, 'text': text[:240], 'note': note})

    # --- zone
    def zone_of(self, iface):
        if not iface:
            return 'any'
        for z in self.cfg['zones']:
            if iface in z.get('interfaces', []):
                return z['name']
        if not self.create_zones:
            raise Unconv("interfaccia %s senza zona (attiva 'crea zone mancanti')" % iface)
        name = re.sub(r'[^A-Za-z0-9_-]', '-', iface.replace('+', '-any'))[:31] or 'zone'
        base, k = name, 1
        used = {z['name'] for z in self.cfg['zones']}
        while name in used:
            k += 1
            name = '%s-%d' % (base[:27], k)
        self.cfg['zones'].append({'name': name, 'type': 'layer3', 'interfaces': [iface], 'description': 'creata dall\'import',
                                  'mgmt': {'ssh': False, 'gui': False, 'icmp': False, 'sources': []}})
        self.stats['zones_new'] += 1
        return name

    # --- oggetti
    def addr_names(self, items):
        if items is None:
            return ['any']
        out = []
        for kind, val in items:
            out.append(self._addr(kind, val))
        return out

    def _addr(self, kind, val):
        cfg = self.cfg
        typ = 'ip-netmask' if kind == 'net' else 'ip-range'
        idx = getattr(self, '_aidx', None)
        if idx is None:
            idx = self._aidx = {}
            for a in cfg['addresses']:
                try:
                    k = (a['type'], engine._norm_net(a['value']) if a['type'] == 'ip-netmask' else engine._parse_range(a['value']))
                except Exception:
                    continue
                idx.setdefault(k, a['name'])
        if (typ, val) in idx:
            return idx[(typ, val)]
        used = getattr(self, '_aused', None)
        if used is None:
            used = self._aused = {a['name'] for a in cfg['addresses']} | {g['name'] for g in cfg['address_groups']}
        if kind == 'net':
            ip, _, ln = val.partition('/')
            name = ('H-%s' % ip) if ln == '32' else ('N-%s_%s' % (ip, ln))
        else:
            name = 'R-%s' % val.replace('-', '_')
        base, k = name, 1
        while name in used:
            k += 1
            name = '%s-%d' % (base, k)
        used.add(name)
        idx[(typ, val)] = name
        cfg['addresses'].append({'name': name, 'type': typ, 'value': val, 'description': ''})
        self.stats['addresses_new'] += 1
        return name

    def svc_names(self, svc):
        if svc is None:
            return ['any']
        proto, sport, dport, icmp = svc
        cfg = self.cfg
        if proto in ('tcp', 'udp'):
            sp, dp = _ports(sport), _ports(dport)
            sidx = getattr(self, '_sidx', None)
            if sidx is None:
                sidx = self._sidx = {}
                for s in cfg['services']:
                    if s['protocol'] in ('tcp', 'udp'):
                        try:
                            sidx.setdefault((s['protocol'], tuple(engine.parse_ports(s.get('sport', ''))), tuple(engine.parse_ports(s.get('dport', '')))), s['name'])
                        except ValueError:
                            pass
            hit = sidx.get((proto, tuple(sp), tuple(dp)))
            if hit:
                return [hit]
            name = '%s-%s' % (proto, _pname(dp))
            if sp:
                name = '%s-s%s-d%s' % (proto, _pname(sp), _pname(dp))
            rec = {'name': name, 'protocol': proto, 'dport': _pval(dp), 'sport': _pval(sp), 'icmp_type': '',
                   'proto': '', 'description': ''}
        elif proto == 'icmp':
            t = (icmp or '').strip()
            for s in cfg['services']:
                if s['protocol'] == 'icmp' and (s.get('icmp_type') or '').strip() == t:
                    return [s['name']]
            name = 'icmp-%s' % (t.replace('/', '_') if t else 'all')
            rec = {'name': name, 'protocol': 'icmp', 'dport': '', 'sport': '', 'icmp_type': t, 'proto': '', 'description': ''}
        else:
            for s in cfg['services']:
                if s['protocol'] == 'other' and s.get('proto') == proto:
                    return [s['name']]
            name = 'proto-%s' % proto
            rec = {'name': name, 'protocol': 'other', 'dport': '', 'sport': '', 'icmp_type': '', 'proto': proto, 'description': ''}
        if len(name) > 60:
            name = name[:50] + '-' + hashlib.sha1(name.encode()).hexdigest()[:6]
            rec['name'] = name
        used = {s['name'] for s in cfg['services']} | {g['name'] for g in cfg['service_groups']}
        base, k = rec['name'], 1
        while rec['name'] in used:
            k += 1
            rec['name'] = '%s-%d' % (base, k)
        cfg['services'].append(rec)
        if proto in ('tcp', 'udp'):
            self._sidx[(proto, tuple(sp), tuple(dp))] = rec['name']
        self.stats['services_new'] += 1
        return [rec['name']]

    # --- match
    def match_of(self, m):
        svc = None
        if m['proto'] in ('tcp', 'udp'):
            svc = (m['proto'], m['sport'] or '', m['dport'] or '', None)
        elif m['proto'] == 'icmp':
            svc = ('icmp', '', '', m['icmp'] or '')
        elif m['proto']:
            svc = (m['proto'], '', '', None)
        return {'iif': m['iif'], 'oif': m['oif'], 'src': m['src'], 'dst': m['dst'], 'svc': svc}

    def state_check(self, m):
        st = m['states']
        if not st:
            return
        if 'NEW' in st:
            return                      # gia' implicito: ESTABLISHED/RELATED sono accettati a monte
        if st <= {'ESTABLISHED', 'RELATED'}:
            raise Skip("stato ESTABLISHED/RELATED: gestito automaticamente da pafw")
        if st == {'INVALID'} and m['target'] in ('DROP', 'REJECT', 'LOG'):
            raise Skip("stato INVALID: gestito automaticamente da pafw")
        raise Unconv("match di stato non rappresentabile: %s" % ','.join(sorted(st)))

    # --- spianamento FORWARD
    def convert_rule(self, table, rule, ctx, depth, trail):
        m = parse_rule(rule['tokens'])
        if m['bad']:
            raise Unconv(', '.join(sorted(set(m['bad']))))
        self.state_check(m)
        match = _merge(ctx, self.match_of(m))
        tg = m['target']
        if tg in ('ACCEPT', 'DROP', 'REJECT'):
            return [{'match': match, 'action': {'ACCEPT': 'allow', 'DROP': 'drop', 'REJECT': 'reject'}[tg], 'log': False,
                     'comment': m['comment'], 'text': rule['text']}]
        if tg == 'LOG':
            return [{'match': match, 'log_only': True, 'text': rule['text']}]
        if tg == 'RETURN':
            if _is_empty(self.match_of(m)):
                raise StopChain()
            raise Unconv("RETURN condizionato")
        chain = self.t.get(table, {}).get(tg)
        if chain is not None and tg not in BUILTIN.get(table, ()):
            if depth >= 6 or tg in trail:
                raise Unconv("catene annidate troppo (o ricorsive): %s" % tg)
            return self.flatten(table, tg, match, depth + 1, trail + (tg,), m['comment'] or rule['text'])
        raise Unconv("target %s non supportato" % tg)

    def flatten(self, table, chain, ctx, depth, trail, via=''):
        out, pending = [], None
        for rule in self.t[table][chain]['rules']:
            try:
                res = self.convert_rule(table, rule, ctx, depth, trail)
            except Skip:
                continue
            except Dead:
                continue
            except StopChain:
                break
            for r in res:
                if r.get('log_only'):
                    pending = r
                    continue
                if pending is not None and _match_key(pending['match']) == _match_key(r['match']):
                    r['log'] = True
                pending = None
                if via and not r['comment']:
                    r['comment'] = via if len(via) < 80 else ''
                out.append(r)
        return out

    # --- grezze
    def raw_chain_closure(self, table, chain, sink):
        """Aggiunge a sink la dichiarazione e il corpo di una catena utente e di quelle che richiama."""
        if (table, chain) in self.raw_done:
            return
        self.raw_done.add((table, chain))
        if chain in BUILTIN.get(table, ()):
            return
        if chain not in self.t.get(table, {}):
            return
        decl = ':%s - [0:0]' % chain
        if table == 'filter' and decl not in self.raw_decl:
            self.raw_decl.append(decl)
        if table == 'nat':
            sink.append(decl)
        for r in self.t[table][chain]['rules']:
            sink.append('-A %s %s' % (chain, r['text']))
            tk = r['tokens']
            for j in ('-j', '--jump', '-g', '--goto'):
                if j in tk and tk.index(j) + 1 < len(tk):
                    self.raw_chain_closure(table, tk[tk.index(j) + 1], sink)

    def raw_rule(self, table, chain, rule, sink):
        sink.append('-A %s %s' % (chain, rule['text']))
        tk = rule['tokens']
        for j in ('-j', '--jump', '-g', '--goto'):
            if j in tk and tk.index(j) + 1 < len(tk):
                self.raw_chain_closure(table, tk[tk.index(j) + 1], sink)

    # --- FORWARD
    def do_forward(self):
        ch = self.t['filter']['FORWARD']
        if ch['policy'] not in ('DROP', '-'):
            self.warnings.append("La policy di FORWARD era %s: pafw scarta tutto cio' che non e' permesso da una regola" % ch['policy'])
        pending = None
        n = 0
        for idx, rule in enumerate(ch['rules'], 1):
            self.stats['forward_rules'] += 1
            where = 'FORWARD #%d' % idx
            try:
                res = self.convert_rule('filter', rule, EMPTY, 0, ('FORWARD',))
            except Skip as e:
                self.stats['forward_skipped'] += 1
                self.item('skip', where, rule['text'], str(e))
                continue
            except Dead:
                self.item('skip', where, rule['text'], "regola irraggiungibile (criteri incompatibili)")
                continue
            except StopChain:
                continue
            except Unconv as e:
                self.stats['forward_raw'] += 1
                self.raw_rule('filter', 'FORWARD', rule, self.raw_forward)
                self.item('raw', where, rule['text'], str(e))
                pending = None
                continue
            made = 0
            for r in res:
                if r.get('log_only'):
                    pending = r
                    continue
                if pending is not None and _match_key(pending['match']) == _match_key(r['match']):
                    r['log'] = True
                    pending = None
                else:
                    pending = None
                try:
                    self.add_security_rule(r, where)
                    made += 1
                except Unconv as e:
                    self.stats['forward_raw'] += 1
                    self.raw_rule('filter', 'FORWARD', rule, self.raw_forward)
                    self.item('raw', where, rule['text'], str(e))
            if made:
                self.stats['forward_converted'] += 1
                self.item('ok', where, rule['text'], '%d regola/e' % made if made > 1 else '')
            elif not res or all(r.get('log_only') for r in res):
                self.item('warn', where, rule['text'], "solo LOG senza regola con gli stessi criteri: ignorata")

    def add_security_rule(self, r, where):
        mt = r['match']
        frm, to = [self.zone_of(mt['iif'])], [self.zone_of(mt['oif'])]
        rule = {'id': 'r%d' % self.cfg['next_id'], 'name': '', 'type': 'universal', 'from': frm, 'to': to,
                'source': self.addr_names(mt['src']), 'destination': self.addr_names(mt['dst']),
                'service': self.svc_names(mt['svc']), 'action': r['action'], 'log': bool(r['log']),
                'disabled': False, 'tags': ['import'],
                'description': (r['comment'] or r['text'])[:200], 'import_src': '%s: %s' % (where, r['text'])[:300]}
        self.cfg['next_id'] += 1
        names = {x['name'] for x in self.cfg['rules']}
        k = len(self.new_rules) + 1
        while 'imp-%03d' % k in names:
            k += 1
        rule['name'] = 'imp-%03d' % k
        self.new_rules.append(rule)
        self.cfg['rules'].append(rule)

    # --- INPUT
    def do_input(self):
        ch = self.t['filter']['INPUT']
        if ch['policy'] not in ('DROP', '-'):
            self.warnings.append("La policy di INPUT era %s: pafw scarta tutto cio' che non e' permesso" % ch['policy'])
        for idx, rule in enumerate(ch['rules'], 1):
            txt = rule['text']
            if re.fullmatch(r'-i lo -j ACCEPT', txt.strip()) or 'RELATED,ESTABLISHED' in txt.replace(' ', '') and txt.strip().endswith('ACCEPT') \
                    or ('INVALID' in txt and txt.strip().endswith('DROP')):
                self.item('skip', 'INPUT #%d' % idx, txt, 'gia\' gestita da pafw')
                continue
            self.stats['input_raw'] += 1
            self.raw_rule('filter', 'INPUT', rule, self.raw_input)
            self.item('raw', 'INPUT #%d' % idx, txt, 'regola per il firewall stesso: mantenuta grezza')
            m = parse_rule(rule['tokens'])
            if m['target'] == 'ACCEPT' and m['src'] and not m['bad'] and not m['proto'] and not m['iif']:
                for k, v in m['src']:
                    if k == 'net' and v not in self.input_sources:
                        self.input_sources.append(v)

    # --- NAT
    def do_nat(self):
        nat = self.t.get('nat', {})
        any_nat = False
        for chname in ('PREROUTING', 'POSTROUTING', 'INPUT', 'OUTPUT'):
            for idx, rule in enumerate(nat.get(chname, {'rules': []})['rules'], 1):
                any_nat = True
                where = 'NAT %s #%d' % (chname, idx)
                try:
                    self.nat_rule(chname, rule, where)
                    self.stats['nat_converted'] += 1
                    self.item('ok', where, rule['text'], '')
                except Unconv as e:
                    self.stats['nat_raw'] += 1
                    self.raw_rule('nat', chname, rule, self.raw_nat)
                    self.item('raw', where, rule['text'], str(e))
        for cname, c in nat.items():
            if cname not in BUILTIN['nat'] and c['rules'] and ('nat', cname) not in self.raw_done:
                any_nat = True
                self.raw_chain_closure('nat', cname, self.raw_nat)
        if any_nat:
            self.cfg['settings']['manage_nat'] = True

    def nat_rule(self, chain, rule, where):
        m = parse_rule(rule['tokens'])
        if m['bad']:
            raise Unconv(', '.join(sorted(set(m['bad']))))
        if chain not in ('PREROUTING', 'POSTROUTING'):
            raise Unconv("catena nat %s non modellata" % chain)
        match = self.match_of(m)
        tg, to = m['target'], m['topts']
        rec = {'id': 'n%d' % self.cfg['next_id'], 'name': '', 'from': ['any'], 'to': ['any'], 'source': self.addr_names(match['src']),
               'destination': self.addr_names(match['dst']), 'service': self.svc_names(match['svc']),
               'src_trans': {'type': 'none'}, 'dst_trans': {'type': 'none'}, 'disabled': False,
               'description': (m['comment'] or rule['text'])[:200], 'import_src': '%s: %s' % (where, rule['text'])[:300]}
        if chain == 'POSTROUTING':
            if match['iif']:
                raise Unconv("-i non valido in POSTROUTING")
            if match['oif']:
                rec['to'] = [self.zone_of(match['oif'])]
            if tg == 'ACCEPT':
                pass
            elif tg == 'MASQUERADE':
                if not match['oif']:
                    raise Unconv("MASQUERADE senza interfaccia di uscita")
                if '--to-ports' in to:
                    raise Unconv("MASQUERADE con --to-ports")
                rec['src_trans'] = {'type': 'dynamic-ip-and-port', 'translated': 'interface'}
            elif tg == 'SNAT':
                v = to.get('--to-source') or to.get('--to')
                if not v or ':' in v:
                    raise Unconv("SNAT con porte o senza indirizzo")
                try:
                    engine._nat_addr(v, 'dynamic-ip-and-port')
                except Exception:
                    raise Unconv("indirizzo SNAT non valido")
                rec['src_trans'] = {'type': 'dynamic-ip-and-port', 'translated': v}
            elif tg == 'NETMAP':
                v = to.get('--to')
                try:
                    engine._nat_addr(v, 'static-ip')
                except Exception:
                    raise Unconv("NETMAP non valido")
                rec['src_trans'] = {'type': 'static-ip', 'translated': v}
            else:
                raise Unconv("target nat %s non modellato" % tg)
        else:
            if match['oif']:
                raise Unconv("-o non valido in PREROUTING")
            if tg != 'DNAT':
                raise Unconv("target %s in PREROUTING non modellato" % tg)
            v = to.get('--to-destination') or to.get('--to')
            if not v or '-' in v:
                raise Unconv("DNAT con range di indirizzi o senza destinazione")
            ip, _, port = v.partition(':')
            try:
                ipaddress.IPv4Address(ip)
            except Exception:
                raise Unconv("indirizzo DNAT non valido")
            if port and (not port.isdigit() or match['svc'] is None or match['svc'][0] not in ('tcp', 'udp')):
                raise Unconv("porta DNAT senza servizio tcp/udp")
            if match['iif']:
                rec['from'] = [self.zone_of(match['iif'])]
            rec['dst_trans'] = {'type': 'static', 'address': ip, 'port': port}
        self.cfg['next_id'] += 1
        names = {x['name'] for x in self.cfg['nat_rules']}
        k = len(self.new_nat) + 1
        while 'nat-imp-%03d' % k in names:
            k += 1
        rec['name'] = 'nat-imp-%03d' % k
        self.new_nat.append(rec)
        self.cfg['nat_rules'].append(rec)

    # --- tutto
    def run(self):
        if self.create_zones:
            for i in self.known_ifaces:
                try:
                    self.zone_of(i)
                except Unconv:
                    pass
        self.do_forward()
        self.do_input()
        self.do_nat()
        st = self.cfg['settings']
        # i corpi delle catene utente richiamate da INPUT vanno nel blocco FORWARD (stessa tabella filter)
        rin = [l for l in self.raw_input if l.startswith('-A INPUT ')]
        self.raw_forward = self.raw_forward + [l for l in self.raw_input if not l.startswith('-A INPUT ')]
        self.raw_input = rin
        add_hdr = ['# --- importato da iptables esistente ---']
        if self.raw_decl or self.raw_forward:
            st['raw_forward'] = '\n'.join(filter(None, [st.get('raw_forward', '')] + add_hdr + self.raw_decl + self.raw_forward))
        if self.raw_input:
            st['raw_input'] = '\n'.join(filter(None, [st.get('raw_input', '')] + add_hdr + self.raw_input))
        if self.raw_nat:
            st['raw_nat'] = '\n'.join(filter(None, [st.get('raw_nat', '')] + add_hdr + self.raw_nat))
        if self.stats['forward_raw']:
            self.warnings.append("%d regole FORWARD non convertite restano GREZZE (Device > Setup > Avanzate) e vengono valutate "
                                 "PRIMA delle regole a zone: l'ordine originale non e' garantito, rivedile a mano." % self.stats['forward_raw'])
        if self.stats['input_raw']:
            self.warnings.append("Le regole INPUT (traffico verso il firewall) sono state mantenute grezze, invariate.")
        if self.input_sources:
            self.warnings.append("Reti con ACCEPT totale verso il firewall trovate in INPUT: %s. Per il commit serve comunque "
                                 "indicare i 'Permitted IP addresses' in Device > Management (anti-lockout)." % ', '.join(self.input_sources[:12]))
        for tname in ('mangle', 'raw'):
            if any(c['rules'] for c in self.t.get(tname, {}).values()):
                self.warnings.append("La tabella %s contiene regole: NON importata (pafw gestisce solo filter e nat)." % tname)
        if self.stats['nat_converted'] or self.stats['nat_raw']:
            self.warnings.append("NAT importato: 'Gestisci tabella NAT' attivato. Il commit sostituira' l'intera tabella nat.")
        return self.cfg


def run_import(cfg, text, create_zones=True, known_ifaces=()):
    """-> (nuova_cfg, report). Non modifica cfg."""
    tables, warns = parse_input(text)
    if any('PAFW' in ' '.join(r['tokens']) or 'PF_' in c for c, d in tables.get('filter', {}).items() for r in d['rules']):
        raise ValueError("Queste regole sono gia' gestite da pafw: l'import serve per un firewall legacy")
    if not any(c['rules'] for t in ('filter', 'nat') for c in tables.get(t, {}).values()):
        raise ValueError("Nessuna regola trovata nell'input (atteso output di iptables-save o script con comandi iptables)")
    new = copy.deepcopy(cfg)
    engine.upgrade(new)
    imp = Importer(new, tables, create_zones, known_ifaces)
    imp.warnings += warns[:20]
    imp.run()
    errs, w2 = engine.validate(new)
    report = {'stats': imp.stats, 'items': imp.items, 'warnings': imp.warnings, 'errors': errs,
              'truncated': imp.stats['forward_rules'] + imp.stats['nat_converted'] + imp.stats['nat_raw'] + imp.stats['input_raw'] > MAX_ITEMS}
    return new, report
