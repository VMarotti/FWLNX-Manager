"""Log traffico su disco: raccolta via NFLOG, un database SQLite per ora, retention e ricerca.

Il kernel passa ogni nuova connessione (target NFLOG) direttamente a pafw-logd: niente log del kernel, niente journal.
File: <log_dir>/traffic-AAAAMMGG-HH.db, indicizzato per sorgente, destinazione e porta di destinazione.
"""
import errno
import json
import os
import re
import select
import shutil
import socket
import sqlite3
import struct
import time
from datetime import datetime, timedelta
from urllib.parse import quote

FILE_RE = re.compile(r'^traffic-(\d{8}-\d\d)\.db$')
OLD_RE = re.compile(r'^traffic-(\d{8}-\d\d)\.log(\.gz)?$')   # formato testo della 0.9.1: solo da eliminare
TAG = re.compile(r'PAFW (\S+)(?: ([ADR]))? ')
NFLOG_GROUP = 77
MIN_FREE_MB = 500          # sotto questa soglia di spazio libero si eliminano i file piu' vecchi
DEDUP_SECONDS = 60         # pacchetti identici (stessa connessione, stessa regola) entro 60 s: una riga sola
ACTIONS = ('allow', 'drop', 'reject')
RECENT_SECONDS = 900         # salvataggio su disco spento: ultimi 15 minuti tenuti in memoria (/run)
RECENT_MAX_MB = 300          # tetto di sicurezza per quella memoria: oltre, si scartano i piu' vecchi
RECENT_FILE = 'recent.db'
PROTOS = {1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 112: 'VRRP', 132: 'SCTP'}

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS t(ts INTEGER, src INTEGER, dst INTEGER, proto INTEGER, sport INTEGER, dport INTEGER,
                             iif INTEGER, oif INTEGER, rule INTEGER, act INTEGER);
CREATE TABLE IF NOT EXISTS names(id INTEGER PRIMARY KEY, v TEXT UNIQUE);
CREATE INDEX IF NOT EXISTS t_src ON t(src);
CREATE INDEX IF NOT EXISTS t_dst ON t(dst);
CREATE INDEX IF NOT EXISTS t_dport ON t(dport);
CREATE INDEX IF NOT EXISTS t_rule ON t(rule);
CREATE INDEX IF NOT EXISTS t_deny ON t(act) WHERE act>0;
"""


def rule_names(cfg):
    return {r['id']: r['name'] for r in (cfg or {}).get('rules', [])}


def rule_of(prefix, names):
    """prefisso NFLOG -> (nome regola, azione) oppure None"""
    m = TAG.search(prefix)
    if not m:
        return None
    tag, act = m.group(1), m.group(2)
    if act:
        return names.get(tag, tag), 'ADR'.index(act)
    rule = {'def-inter': 'interzone-default', 'def-intra': 'intrazone-default', 'in-drop': 'input-default',
            'fwd-nozone': 'forward: interfaccia senza zona'}.get(tag, tag)
    return rule, 0 if tag == 'def-intra' else 1


# ------------------------------------------------------------------ filtri (stessa sintassi di ui/app.js)
FIELDS = ['addr.src', 'addr.dst', 'addr', 'port.src', 'port.dst', 'port', 'proto', 'action', 'rule',
          'interface.src', 'interface.dst', 'interface', 'receive_time']
PROTO = {'2': 'IGMP', '47': 'GRE', '50': 'ESP', '112': 'VRRP'}


def _ip4(s):
    m = re.fullmatch(r'([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)', s or '')
    if not m or any(int(x) > 255 for x in m.groups()):
        return None
    a, b, c, d = (int(x) for x in m.groups())
    return (a << 24) | (b << 16) | (c << 8) | d


def _net(text):
    parts = text.split('/')
    base = _ip4(parts[0])
    bits = parts[1] if len(parts) > 1 else None
    if base is None or (bits is not None and not (re.fullmatch('[0-9]+', bits) and int(bits) <= 32)):
        raise ValueError('indirizzo non valido: ' + text)
    n = 32 if bits is None else int(bits)
    mask = (0xffffffff << (32 - n)) & 0xffffffff
    return base & mask, mask


def norm_time(v, end):
    m = re.fullmatch(r'([0-9]{4})[/-]([0-9]{2})[/-]([0-9]{2})(?:[ T]([0-9]{2})(?::([0-9]{2})(?::([0-9]{2}))?)?)?', v)
    if not m:
        raise ValueError("data non valida: %s (usa 'AAAA/MM/GG HH:MM:SS')" % v)
    y, mo, d, h, mi, s = m.groups()
    return '%s-%s-%sT%s:%s:%s' % (y, mo, d, h or ('23' if end else '00'), mi or ('59' if end else '00'), s or ('59' if end else '00'))


def _ids(names, test):
    return [i for i, v in names.items() if test(v.lower())]


def _in(cols, ids):
    if not ids:
        return '0', []
    marks = ','.join('?' * len(ids))
    return '(' + ' OR '.join('%s IN (%s)' % (c, marks) for c in cols) + ')', ids * len(cols)


def _range(cols, lo, hi):
    if lo == hi:
        return '(' + ' OR '.join(c + '=?' for c in cols) + ')', [lo] * len(cols)
    return '(' + ' OR '.join(c + ' BETWEEN ? AND ?' for c in cols) + ')', [lo, hi] * len(cols)


def _not(f):
    return 'NOT ' + f[0], f[1], False


def _join(word, parts):
    # l'indice aiuta se almeno una condizione in AND lo usa; in OR devono usarlo tutte
    idx = (any if word == ' AND ' else all)(p[2] for p in parts)
    sqls = [p[0] for p in parts]
    if word == ' AND ' and idx:   # c'e' un indirizzo o una porta: e' quello l'indice selettivo, non regola/azione
        sqls = [s if p[2] else s.replace('rule=?', '+rule=?').replace('act>0', '+act>0') for s, p in zip(sqls, parts)]
    return '(' + word.join(sqls) + ')', [x for p in parts for x in p[1]], idx


def _epoch(text):
    return int(datetime.fromisoformat(text).timestamp())


def _leaf(names, field, op, val):
    """-> (SQL, parametri, usa_indice)"""
    if field not in FIELDS:
        raise ValueError('campo sconosciuto: ' + field)
    if field == 'receive_time':
        if op not in ('geq', 'leq'):
            raise ValueError('receive_time vuole geq oppure leq')
        return '(ts%s?)' % ('>=' if op == 'geq' else '<='), [_epoch(norm_time(val, op == 'leq'))], False
    if op not in ('eq', 'neq', 'in', 'notin', 'contains'):
        raise ValueError('operatore non valido: ' + op)
    v, idx = val.lower(), False
    if field.startswith('addr'):
        base, mask = _net(val)
        cols = {'addr.src': ('src',), 'addr.dst': ('dst',), 'addr': ('src', 'dst')}[field]
        sql, par = _range(cols, base, base | (~mask & 0xffffffff))
        idx = True
    elif field.startswith('port'):
        if not re.fullmatch('[0-9]{1,5}(-[0-9]{1,5})?', val):
            raise ValueError('porta non valida: ' + val)
        lo, _, hi = val.partition('-')
        cols = {'port.src': ('sport',), 'port.dst': ('dport',), 'port': ('sport', 'dport')}[field]
        sql, par = _range(cols, int(lo), int(hi or lo))
        idx = field == 'port.dst'
    elif field == 'proto':
        nums = [n for n, name in PROTOS.items() if name.lower() == v] or ([int(v)] if v.isdigit() else [])
        sql, par = _in(('proto',), nums)
    elif field == 'action':
        a = {'deny': 'drop', 'reset-client': 'reject'}.get(v, v)
        sql, par = _in(('act',), [ACTIONS.index(a)] if a in ACTIONS else [])
        if a in ACTIONS[1:]:      # drop e reject sono pochi: indice dedicato
            sql = '(act>0 AND %s)' % sql
    elif field == 'rule':
        ids = _ids(names, (lambda s: v in s) if op == 'contains' else (lambda s: s == v))
        sql, par = ('rule=?', ids) if len(ids) == 1 else _in(('rule',), ids)
    else:
        cols = {'interface.src': ('iif',), 'interface.dst': ('oif',), 'interface': ('iif', 'oif')}[field]
        sql, par = _in(cols, _ids(names, lambda s: s == v))
    f = (sql, par, idx)
    return _not(f) if op in ('neq', 'notin') else f


def _free_text(names, q):
    """testo senza operatori: indirizzo (anche parziale o con /n), porta, oppure pezzo di un nome"""
    if re.fullmatch(r'[0-9]+(\.[0-9]*){1,3}(/[0-9]+)?', q):
        parts = q.split('/')[0].rstrip('.').split('.')
        if '/' not in q and len(parts) < 4:
            q = '.'.join(parts + ['0'] * (4 - len(parts))) + '/%d' % (8 * len(parts))
        base, mask = _net(q)
        sql, par = _range(('src', 'dst'), base, base | (~mask & 0xffffffff))
        return sql, par, True
    if q.isdigit():
        sql, par = _range(('sport', 'dport'), int(q), int(q))
        return sql, par, False
    s = q.lower()
    found = [_in(('rule', 'iif', 'oif'), _ids(names, lambda v: s in v)),
             _in(('act',), [i for i, a in enumerate(ACTIONS) if s in a]),
             _in(('proto',), [n for n, p in PROTOS.items() if s in p.lower()])]
    return '(' + ' OR '.join(f[0] for f in found) + ')', [x for f in found for x in f[1]], False


def compile_filter(text, names=None):
    """Filtro del Monitor -> (SQL, parametri, usa_indice). names: {id: nome} del file che si interroga."""
    q = (text or '').strip()
    names = names or {}
    if not q:
        return '1', [], False
    if len(q) > 2000:
        raise ValueError('filtro troppo lungo')
    if not re.search(r'\s(eq|neq|in|notin|geq|leq|contains)\s', q, re.I):
        return _free_text(names, q)
    tok = re.findall(r'\(|\)|\'[^\']*\'|"[^"]*"|[^\s()\'"]+', q)
    pos = [0, 0]   # indice, profondita'

    def peek():
        return tok[pos[0]].lower() if pos[0] < len(tok) else ''

    def nxt():
        if pos[0] >= len(tok):
            raise ValueError('filtro incompleto')
        pos[0] += 1
        return tok[pos[0] - 1]

    def join(sub, word, fn):
        parts = [sub()]
        while peek() == word:
            nxt()
            parts.append(sub())
        return parts[0] if len(parts) == 1 else _join(fn, parts)

    def or_():
        return join(and_, 'or', ' OR ')

    def and_():
        return join(unary, 'and', ' AND ')

    def unary():
        nots = 0
        while peek() == 'not':
            nxt()
            nots += 1
        if peek() == '(':
            nxt()
            pos[1] += 1
            if pos[1] > 40:
                raise ValueError('troppe parentesi annidate')
            f = or_()
            if nxt() != ')':
                raise ValueError('manca una parentesi )')
            pos[1] -= 1
        else:
            field, op, raw = nxt().lower(), nxt().lower(), nxt()
            if raw in ('(', ')'):
                raise ValueError('valore mancante dopo ' + op)
            f = _leaf(names, field, op, re.sub('^[\'"]|[\'"]$', '', raw))
        if nots % 2:
            return _not(f)
        return f

    f = or_()
    if pos[0] < len(tok):
        raise ValueError("testo in piu': %s (manca and / or?)" % tok[pos[0]])
    return f


# ------------------------------------------------------------------ file su disco
def files(log_dir):
    """-> [(chiave 'AAAAMMGG-HH', percorso)] dal piu' vecchio al piu' nuovo"""
    try:
        names = os.listdir(log_dir)
    except OSError:
        return []
    return sorted((m.group(1), os.path.join(log_dir, n)) for n in names for m in [FILE_RE.match(n)] if m)


def _size(p):
    total = 0
    for x in (p, p + '-wal', p + '-shm'):
        try:
            total += os.path.getsize(x)
        except OSError:
            pass
    return total


def _remove(p):
    for x in (p, p + '-wal', p + '-shm'):
        try:
            os.remove(x)
        except OSError:
            pass


def info(log_dir):
    fl = files(log_dir)
    state, age = {}, None
    try:
        p = os.path.join(log_dir, '.state')
        age = time.time() - os.path.getmtime(p)
        with open(p) as f:
            state = json.load(f)
    except (OSError, ValueError):
        pass
    first = None
    if fl:
        k = fl[0][0]
        first = '%s-%s-%s %s:00' % (k[:4], k[4:6], k[6:8], k[9:])
    try:
        free = shutil.disk_usage(log_dir).free // 1048576
    except OSError:
        free = None
    lost = state.get('lost', 0) if isinstance(state, dict) else 0
    return {"dir": log_dir, "bytes": sum(_size(p) for _, p in fl), "files": len(fl), "oldest": first,
            "free_mb": free, "collector": age is not None and age < 60, "lost": lost}


def recent_info(ram_dir):
    """Anello in memoria: quanti eventi ci sono e da quando."""
    path = os.path.join(ram_dir, RECENT_FILE)
    try:
        con = sqlite3.connect('file:%s?mode=ro' % quote(path), uri=True, timeout=5)
        try:
            n, first = con.execute('SELECT COUNT(*), MIN(ts) FROM t').fetchone()
        finally:
            con.close()
    except sqlite3.Error:
        n, first = 0, None
    return {"recent": n, "recent_minutes": RECENT_SECONDS // 60, "recent_max_mb": RECENT_MAX_MB, "recent_since": datetime.fromtimestamp(first).strftime('%d/%m %H:%M:%S') if first else None}


def snapshot_copy(ram_dir):
    """Copia in memoria dell'anello (vista bloccata): -> (connessione, byte) o (None, 0) se non c'e' ancora."""
    path = os.path.join(ram_dir, RECENT_FILE)
    if not os.path.exists(path):
        return None, 0
    src = sqlite3.connect('file:%s?mode=ro' % quote(path), uri=True, timeout=10)
    try:
        mem = sqlite3.connect(':memory:', check_same_thread=False)
        src.backup(mem)
    finally:
        src.close()
    size = mem.execute('PRAGMA page_count').fetchone()[0] * mem.execute('PRAGMA page_size').fetchone()[0]
    return mem, size


def _ip(n):
    return '%d.%d.%d.%d' % (n >> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255)


def _row(r, names):
    ts, src, dst, proto, sport, dport, iif, oif, rule, act = r
    return {"time": datetime.fromtimestamp(ts).astimezone().isoformat(timespec='seconds'), "rule": names.get(rule, ''),
            "action": ACTIONS[act], "in": names.get(iif, ''), "out": names.get(oif, ''), "src": _ip(src), "dst": _ip(dst),
            "proto": PROTOS.get(proto, str(proto)), "sport": '' if sport < 0 else str(sport), "dport": '' if dport < 0 else str(dport)}


def search(log_dir, flt='', start='', end='', offset=0, limit=100, budget=20.0, ram_dir=None, con=None):
    """Eventi dal piu' recente. start/end: 'AAAA-MM-GG[ T]HH:MM:SS' (ora locale del firewall)."""
    compile_filter(flt)            # errori di sintassi subito, anche senza file
    lo = norm_time(start, False) if start else ''
    hi = norm_time(end, True) if end else ''
    t0, res, skip, partial, error = time.time(), [], offset, None, None
    copy = con
    if copy is not None:    # vista bloccata: copia in memoria, resta aperta
        todo = [(None, None)]
    elif ram_dir:           # salvataggio su disco spento: si cerca solo nell'anello in memoria
        ring = os.path.join(ram_dir, RECENT_FILE)
        todo = [(None, ring)] if os.path.exists(ring) else []
    else:
        todo = reversed(files(log_dir))
    for key, path in todo:
        hour = '%s-%s-%sT%s' % (key[:4], key[4:6], key[6:8], key[9:]) if key else ''
        if hour and ((hi and hour > hi[:13]) or (lo and hour < lo[:13])):
            continue
        if time.time() - t0 > budget:
            partial = hour.replace('T', ' ') + ':59:59'
            break
        try:
            con = copy if copy is not None else sqlite3.connect('file:%s?mode=ro' % quote(path), uri=True, timeout=5)
        except sqlite3.Error as e:
            if os.path.exists(path):
                error = '%s: %s' % (os.path.basename(path), e)
            continue
        try:
            con.set_progress_handler(lambda: time.time() - t0 > budget, 100000)
            names = dict(con.execute('SELECT id, v FROM names'))
            sql, par, idx = compile_filter(flt, names)
            if lo and (not hour or hour == lo[:13]):
                sql, par = sql + ' AND ts>=?', par + [_epoch(lo)]
            if hi and (not hour or hour == hi[:13]):
                sql, par = sql + ' AND ts<=?', par + [_epoch(hi)]
            if skip:
                n = con.execute('SELECT COUNT(*) FROM t WHERE ' + sql, par).fetchone()[0]
                if n <= skip:
                    skip -= n
                    continue
            # "+rowid" obbliga SQLite a usare l'indice invece di scorrere tutta l'ora dal fondo
            q = 'SELECT * FROM t WHERE %s ORDER BY %srowid DESC LIMIT ? OFFSET ?' % (sql, '+' if idx else '')
            rows = con.execute(q, par + [limit - len(res) + 1, skip]).fetchall()
            skip = 0
            res += [_row(r, names) for r in rows]
        except sqlite3.DatabaseError as e:
            if 'interrupted' in str(e):
                partial = hour.replace('T', ' ') + ':59:59'
                break
            if path is None or os.path.exists(path):        # non un file appena eliminato dalla retention
                error = '%s: %s' % (os.path.basename(path or 'vista bloccata'), e)
            continue
        finally:
            if copy is None:
                con.close()
            else:
                copy.set_progress_handler(None, 0)
        if len(res) > limit:
            return {"logs": res[:limit], "more": True, "partial": None, "error": error}
    return {"logs": res, "more": False, "partial": partial, "error": error}


# ------------------------------------------------------------------ scrittura
def purge(log_dir, days, max_mb, now=None):
    """Elimina i file oltre la retention, poi i piu' vecchi finche' si sta nel limite di spazio."""
    now = now or datetime.now()
    limit_key = (now - timedelta(days=days, hours=1)).strftime('%Y%m%d-%H')
    current = now.strftime('%Y%m%d-%H')
    try:
        for n in os.listdir(log_dir):
            m = OLD_RE.match(n)
            if m and m.group(1) < limit_key:
                os.remove(os.path.join(log_dir, n))
    except OSError:
        pass
    keep = []
    for key, path in files(log_dir):
        if key < limit_key:
            _remove(path)
        else:
            keep.append((key, path))
    total = sum(_size(p) for _, p in keep)
    for key, path in keep:
        low = shutil.disk_usage(log_dir).free < MIN_FREE_MB * 1048576
        if (total <= max_mb * 1048576 and not low) or key >= current:
            break
        total -= _size(path)
        _remove(path)


def seal(con):
    """File chiuso = niente WAL: cosi' si legge anche da un filesystem in sola lettura (ProtectSystem)."""
    try:
        con.execute('PRAGMA busy_timeout=500')
        con.execute('PRAGMA journal_mode=DELETE')
    except sqlite3.Error:
        pass                    # qualcuno lo sta leggendo: ci riprova housekeeping()


def _is_wal(path):
    try:
        with open(path, 'rb') as f:
            return f.read(19)[18:] == b'\x02'
    except OSError:
        return False


class Writer:
    def __init__(self, log_dir, running_json, ram_dir=None):
        self.dir, self.running, self.ram = log_dir, running_json, ram_dir or log_dir
        self.store = None          # None = non ancora letto dalla configurazione
        self.con, self.key, self.cfg_mtime, self.cfg_names, self.ids = None, None, None, {}, {}
        self.days, self.max_mb = 2, 10240
        self.pending, self.seen, self.lost = [], {}, 0
        self.state = os.path.join(log_dir, '.state')
        try:
            with open(self.state) as f:
                self.lost = int(json.load(f).get('lost', 0))
        except (OSError, ValueError, AttributeError, TypeError):
            pass
        self.reload()
        if self.store is None:
            self.store = True
        if self.store:
            _remove(os.path.join(self.ram, RECENT_FILE))

    def reload(self):
        try:
            m = os.path.getmtime(self.running)
            if m != self.cfg_mtime:
                with open(self.running) as f:
                    cfg = json.load(f).get('config', {})
                self.cfg_names = rule_names(cfg)
                st = cfg.get('settings', {})
                if 'log_all' in st:      # config scritta da una versione precedente: valgono i nuovi valori
                    self.days = max(1, int(st.get('log_days', 2)))
                    self.max_mb = max(100, min(10240, int(st.get('log_max_mb', 10240))))
                store = st.get('log_store', True) is not False
                if store != self.store:
                    if self.store is not None:     # cambio a caldo: l'anello riparte vuoto (o sparisce)
                        self._close()
                        _remove(os.path.join(self.ram, RECENT_FILE))
                    self.store = store
                self.cfg_mtime = m
        except (OSError, ValueError, AttributeError):
            pass

    def learn(self, prefix):
        """Regola appena creata, ID non ancora noto: rileggo subito la configurazione. Durante il commit le regole
        sono gia' attive ma running.json non e' ancora scritto: in quel caso il nome si prende dal candidate."""
        m = TAG.search(prefix)
        if not m or not m.group(2) or m.group(1) in self.cfg_names:
            return
        self.reload()
        if m.group(1) in self.cfg_names:
            return
        try:
            with open(os.path.join(os.path.dirname(self.running), 'candidate.json')) as f:
                name = rule_names(json.load(f).get('config', {})).get(m.group(1))
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            return
        if name:
            self.cfg_names[m.group(1)] = name

    def add(self, ts, prefix, iif, oif, src, dst, proto, sport, dport):
        self.learn(prefix)
        hit = rule_of(prefix, self.cfg_names)
        if not hit:
            return
        key = (src, dst, proto, sport, dport, hit)
        if ts - self.seen.get(key, -DEDUP_SECONDS) < DEDUP_SECONDS:
            return
        self.seen[key] = ts
        self.pending.append((int(ts), src, dst, proto, sport, dport, iif, oif, hit[0], hit[1]))

    def _open(self, key):
        self._close()
        path = os.path.join(self.dir, 'traffic-%s.db' % key) if key else os.path.join(self.ram, RECENT_FILE)
        self.con = sqlite3.connect(path, timeout=10)
        os.chmod(path, 0o640)
        self.con.executescript(SCHEMA)
        self.key = key or 'recent'
        self.ids = {v: i for i, v in self.con.execute('SELECT id, v FROM names')}

    def _close(self):
        if self.con:
            self.con.commit()
            seal(self.con)
            self.con.close()
            self.con, self.key = None, None

    def _id(self, v):
        i = self.ids.get(v)
        if i is None:
            i = self.ids[v] = self.con.execute('INSERT INTO names(v) VALUES (?)', (v,)).lastrowid
        return i

    def flush(self):
        if not self.pending:
            return
        rows, self.pending = self.pending, []
        if not self.store:
            if self.key != 'recent':
                self._open(None)
            with self.con:
                self._insert(rows)
            self.trim()
            return
        by_hour = {}
        for r in rows:
            by_hour.setdefault(time.strftime('%Y%m%d-%H', time.localtime(r[0])), []).append(r)
        for key, part in sorted(by_hour.items()):
            if key != self.key:
                self._open(key)
            with self.con:
                self._insert(part)

    def trim(self, now=None):
        """Anello in memoria: via cio' che ha piu' di 15 minuti; poi il tetto di dimensione."""
        if not self.con or self.key != 'recent':
            return
        with self.con:
            first = self.con.execute('SELECT rowid FROM t WHERE ts>=? ORDER BY rowid LIMIT 1',
                                     (int((now or time.time()) - RECENT_SECONDS),)).fetchone()
            if first:
                self.con.execute('DELETE FROM t WHERE rowid<?', first)
            else:
                self.con.execute('DELETE FROM t')
        size = self.con.execute('PRAGMA page_size').fetchone()[0]
        while True:
            used = self.con.execute('PRAGMA page_count').fetchone()[0] - self.con.execute('PRAGMA freelist_count').fetchone()[0]
            if used * size <= RECENT_MAX_MB * 1048576:
                return
            lo, hi = self.con.execute('SELECT MIN(rowid), MAX(rowid) FROM t').fetchone()
            if lo is None:
                return
            with self.con:
                self.con.execute('DELETE FROM t WHERE rowid<=?', (lo + (hi - lo) // 100,))

    def _insert(self, rows):
        self.con.executemany('INSERT INTO t VALUES (?,?,?,?,?,?,?,?,?,?)',
                             [r[:6] + (self._id(r[6]), self._id(r[7]), self._id(r[8]), r[9]) for r in rows])

    def housekeeping(self):
        self.reload()
        now = time.time()
        self.seen = {k: t for k, t in self.seen.items() if now - t < DEDUP_SECONDS}
        current = time.strftime('%Y%m%d-%H')
        self.trim(now)
        if self.con and self.key < current:
            self._close()
        for key, path in files(self.dir):   # ore chiuse rimaste in WAL (riavvio, lettura in corso)
            if key < current and _is_wal(path):
                try:
                    con = sqlite3.connect(path, timeout=1)
                    seal(con)
                    con.close()
                except sqlite3.Error:
                    pass
        purge(self.dir, self.days, self.max_mb)
        with open(self.state, 'w') as f:
            json.dump({"lost": self.lost}, f)


# ------------------------------------------------------------------ NFLOG (netlink)
def _attr(t, data):
    n = 4 + len(data)
    return struct.pack('=HH', n, t) + data + b'\0' * (-n % 4)


def _config(sock, group, attr, seq):
    body = struct.pack('=BB', socket.AF_UNSPEC, 0) + struct.pack('>H', group) + attr
    sock.send(struct.pack('=IHHII', 16 + len(body), (4 << 8) | 1, 5, seq, 0) + body)   # REQUEST | ACK
    while True:
        r = sock.recv(65536)
        if struct.unpack_from('=H', r, 4)[0] == 2 and struct.unpack_from('=I', r, 8)[0] == seq:
            err = -struct.unpack_from('=i', r, 16)[0]
            if err:
                raise OSError(err, 'NFLOG gruppo %d: %s' % (group, os.strerror(err)))
            return


def open_nflog(group=NFLOG_GROUP):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)     # NETLINK_NETFILTER
    s.bind((0, 0))
    s.settimeout(5)
    try:
        s.setsockopt(socket.SOL_SOCKET, 33, 16 * 1048576)         # SO_RCVBUFFORCE: assorbe i picchi
    except OSError:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1048576)
    _config(s, group, _attr(1, b'\x01'), 1)                       # CMD bind
    _config(s, group, _attr(2, struct.pack('>IBB', 80, 2, 0)), 2)  # primi 80 byte del pacchetto
    _config(s, group, _attr(4, struct.pack('>I', 50)), 3)         # consegna al massimo dopo 0,5 s
    _config(s, group, _attr(5, struct.pack('>I', 64)), 4)         # oppure ogni 64 pacchetti
    _config(s, group, _attr(6, struct.pack('>H', 1)), 5)          # numero progressivo: si contano i persi
    s.setblocking(False)
    return s


def parse_datagram(data):
    """-> [(prefisso, indice_in, indice_out, seq, pacchetto)]"""
    out, off = [], 0
    while off + 20 <= len(data):
        n, typ = struct.unpack_from('=IH', data, off)
        if n < 20 or off + n > len(data):
            break
        if typ == (4 << 8):
            a, end, attrs = off + 20, off + n, {}
            while a + 4 <= end:
                alen, at = struct.unpack_from('=HH', data, a)
                if alen < 4:
                    break
                attrs[at & 0x3fff] = data[a + 4:a + alen]
                a += (alen + 3) & ~3
            num = lambda k: struct.unpack('>I', attrs[k])[0] if k in attrs else 0
            out.append((attrs.get(10, b'').split(b'\0')[0].decode('utf-8', 'replace'), num(4), num(5),
                        num(12) if 12 in attrs else None, attrs.get(9, b'')))
        off += (n + 3) & ~3
    return out


def parse_packet(p):
    """IPv4 -> (src, dst, proto, sport, dport); porte -1 se il protocollo non ne ha"""
    if len(p) < 20 or p[0] >> 4 != 4:
        return None
    ihl, frag, proto = (p[0] & 15) * 4, struct.unpack_from('>H', p, 6)[0] & 0x1fff, p[9]
    src, dst = struct.unpack_from('>II', p, 12)
    sport = dport = -1
    if proto in (6, 17, 132) and not frag and len(p) >= ihl + 4:
        sport, dport = struct.unpack_from('>HH', p, ihl)
    return src, dst, proto, sport, dport


def collect(log_dir, running_json, ram_dir):
    """Servizio pafw-logd: riceve gli eventi NFLOG e li scrive su disco."""
    os.makedirs(log_dir, mode=0o750, exist_ok=True)
    if ram_dir:
        try:                # sotto systemd la crea RuntimeDirectory=
            os.makedirs(ram_dir, mode=0o750, exist_ok=True)
        except OSError as e:
            print('pafw-logd: %s non disponibile (%s): uso %s' % (ram_dir, e, log_dir), flush=True)
            ram_dir = None
    w = Writer(log_dir, running_json, ram_dir)
    s = open_nflog()
    ifs, expect, flush_at, keep_at = {0: ''}, None, 0.0, 0.0

    def ifname(i):
        if i not in ifs:
            try:
                ifs[i] = socket.if_indextoname(i)
            except OSError:
                return str(i)
        return ifs[i]

    try:
        while True:
            now = time.time()
            if now >= flush_at:
                w.reload()          # nomi nuovi o rinominati entro 1 s (se il file non cambia e' solo uno stat)
                w.flush()
                flush_at = now + 1
            if now >= keep_at:
                ifs = {0: ''}
                w.housekeeping()
                keep_at = now + 10
            if not select.select([s], [], [], 1)[0]:
                continue
            for _ in range(500):
                try:
                    data = s.recv(262144)
                except BlockingIOError:
                    break
                except OSError as e:
                    if e.errno != errno.ENOBUFS:
                        raise
                    continue        # buffer pieno: i persi si contano dal numero progressivo
                now = time.time()
                for prefix, iif, oif, seq, packet in parse_datagram(data):
                    if seq is not None:
                        if expect is not None and seq > expect:
                            w.lost += seq - expect
                        expect = seq + 1
                    f = parse_packet(packet)
                    if f:
                        w.add(now, prefix, ifname(iif), ifname(oif), *f)
    finally:
        w.flush()
        w._close()
