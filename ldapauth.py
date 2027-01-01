"""
ldapauth - autenticazione Active Directory per pafw. Solo libreria standard.

Flusso (nessun account di servizio necessario):
  1. bind semplice come utente (UPN  utente@dominio) su LDAPS
  2. ricerca di appartenenza ai gruppi (anche annidati, matching rule 1.2.840.113556.1.4.1941)
       -> gruppo admin     => ruolo admin
       -> gruppo readonly  => ruolo readonly
       -> nessuno          => accesso negato

Implementa solo il sottoinsieme di LDAPv3 (RFC 4511) che serve: BindRequest, SearchRequest, UnbindRequest.
"""
import re
import socket
import ssl

MATCH_IN_CHAIN = "1.2.840.113556.1.4.1941"
USER_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,127}\Z')
HOST_RE = re.compile(r'^[A-Za-z0-9_.-]{1,253}\Z')


class LDAPError(Exception):
    pass


# ---------------------------------------------------------------- BER
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content=b''):
    return bytes([tag]) + _len(len(content)) + content


def enc_int(n, tag=0x02):
    return tlv(tag, n.to_bytes((n.bit_length() + 8) // 8, 'big'))


def enc_str(s, tag=0x04):
    return tlv(tag, s.encode() if isinstance(s, str) else s)


def enc_bool(v):
    return tlv(0x01, b'\xff' if v else b'\x00')


def read_tlv(buf, pos):
    """-> (tag, start, end) del contenuto."""
    tag = buf[pos]
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + n], 'big')
        pos += n
    return tag, pos, pos + ln


def children(buf, start, end):
    out, p = [], start
    while p < end:
        tag, s, e = read_tlv(buf, p)
        out.append((tag, s, e))
        p = e
    return out


# ---------------------------------------------------------------- filtri
def f_eq(attr, value):
    return tlv(0xA3, enc_str(attr) + enc_str(value))


def f_and(*fs):
    return tlv(0xA0, b''.join(fs))


def f_ext(rule, attr, value):
    return tlv(0xA9, enc_str(rule, 0x81) + enc_str(attr, 0x82) + enc_str(value, 0x83))


# ---------------------------------------------------------------- connessione
class Conn:
    def __init__(self, host, port, tls, verify, ca_file, timeout):
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        if tls == 'ldaps':
            ctx = ssl.create_default_context(cafile=ca_file or None)
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            raw = ctx.wrap_socket(raw, server_hostname=host)
        self.sock = raw
        self.msgid = 0
        self.buf = b''

    def close(self):
        try:
            self.send(0x42, b'', raw_op=True)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def send(self, tag, content, raw_op=False):
        self.msgid += 1
        op = tlv(tag, content)
        self.sock.sendall(tlv(0x30, enc_int(self.msgid) + op))
        return self.msgid

    def _need(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise LDAPError("connessione chiusa dal server")
            self.buf += chunk

    def recv(self):
        """Legge un LDAPMessage -> (msgid, tag_op, payload_bytes_del_messaggio, (start,end) contenuto op)."""
        self._need(2)
        ln = self.buf[1]
        hdr = 2
        if ln & 0x80:
            hdr += ln & 0x7F
            self._need(hdr)
            ln = int.from_bytes(self.buf[2:hdr], 'big')
        self._need(hdr + ln)
        msg, self.buf = self.buf[:hdr + ln], self.buf[hdr + ln:]
        kids = children(msg, *read_tlv(msg, 0)[1:])
        mid = int.from_bytes(msg[kids[0][1]:kids[0][2]], 'big')
        optag, s, e = kids[1]
        return mid, optag, msg, (s, e)


def _result(msg, span):
    """Decodifica un LDAPResult -> (codice, messaggio diagnostico)."""
    kids = children(msg, *span)
    code = int.from_bytes(msg[kids[0][1]:kids[0][2]], 'big')
    diag = msg[kids[2][1]:kids[2][2]].decode('utf-8', 'replace') if len(kids) > 2 else ''
    return code, diag


def bind(conn, dn, password):
    """Bind semplice. -> (ok, diagnostica). Rifiuta password vuote (evita il bind anonimo)."""
    if not password:
        return False, 'password vuota'
    mid = conn.send(0x60, enc_int(3) + enc_str(dn) + enc_str(password, 0x80))
    while True:
        rid, tag, msg, span = conn.recv()
        if rid == mid and tag == 0x61:
            code, diag = _result(msg, span)
            return code == 0, diag


def search(conn, base, flt, attrs, scope=2):
    """-> lista di (dn, {attr: [valori]}). Ignora i referral (0x73)."""
    body = (enc_str(base) + tlv(0x0A, bytes([scope])) + tlv(0x0A, b'\x00') + enc_int(10) + enc_int(10) +
            enc_bool(False) + flt + tlv(0x30, b''.join(enc_str(a) for a in attrs)))
    mid = conn.send(0x63, body)
    out = []
    while True:
        rid, tag, msg, span = conn.recv()
        if rid != mid:
            continue
        if tag == 0x64:
            kids = children(msg, *span)
            dn = msg[kids[0][1]:kids[0][2]].decode('utf-8', 'replace')
            at = {}
            for _, s, e in children(msg, kids[1][1], kids[1][2]):
                k = children(msg, s, e)
                name = msg[k[0][1]:k[0][2]].decode()
                at[name] = [msg[a:b].decode('utf-8', 'replace') for _, a, b in children(msg, k[1][1], k[1][2])]
            out.append((dn, at))
        elif tag == 0x65:
            code, diag = _result(msg, span)
            if code not in (0, 4, 10):      # success, sizeLimitExceeded, referral
                raise LDAPError("ricerca fallita (%d): %s" % (code, diag))
            return out


# ---------------------------------------------------------------- API
DEFAULTS = {"enabled": False, "servers": [], "port": 636, "tls": "ldaps", "verify": True, "ca_file": "",
            "upn_suffix": "", "base_dn": "", "group_admin": "", "group_readonly": "", "timeout": 5}


def validate(cfg):
    errs = []
    if cfg.get('tls') not in ('ldaps', 'none'):
        errs.append("tls deve essere ldaps o none")
    if not (1 <= int(cfg.get('port', 0) or 0) <= 65535):
        errs.append("porta non valida")
    for h in cfg.get('servers', []):
        if not HOST_RE.match(h):
            errs.append("server non valido: %s" % h)
    if cfg.get('enabled'):
        if not cfg.get('servers'):
            errs.append("indica almeno un server")
        if not re.match(r'^[A-Za-z0-9.-]{2,253}\Z', cfg.get('upn_suffix', '')):
            errs.append("UPN suffix non valido (es. example.com)")
        if not cfg.get('base_dn'):
            errs.append("base DN obbligatorio (es. DC=example,DC=com)")
        if not (cfg.get('group_admin') or cfg.get('group_readonly')):
            errs.append("indica almeno un gruppo (admin o readonly): senza gruppi nessuno potrebbe entrare")
    return errs


def authenticate(cfg, user, password):
    """-> 'admin' | 'readonly' | None (credenziali errate o utente fuori dai gruppi). LDAPError se AD irraggiungibile."""
    if not USER_RE.match(user or ''):
        return None
    sam = user
    if '\\' in sam:
        sam = sam.split('\\', 1)[1]
    if '@' in sam:
        sam = sam.split('@', 1)[0]
    upn = user if '@' in user else '%s@%s' % (sam, cfg['upn_suffix'])
    last = None
    for host in cfg['servers']:
        try:
            conn = Conn(host, int(cfg['port']), cfg['tls'], cfg.get('verify', True), cfg.get('ca_file', ''),
                        float(cfg.get('timeout', 5)))
        except (OSError, ssl.SSLError) as e:
            last = LDAPError("%s: %s" % (host, e))
            continue
        try:
            ok, diag = bind(conn, upn, password)
            if not ok:
                return None
            for role, gdn in (('admin', cfg.get('group_admin', '')), ('readonly', cfg.get('group_readonly', ''))):
                if not gdn:
                    continue
                flt = f_and(f_eq('sAMAccountName', sam), f_ext(MATCH_IN_CHAIN, 'memberOf', gdn))
                if search(conn, cfg['base_dn'], flt, ['distinguishedName']):
                    return role
            return None
        except (OSError, ssl.SSLError, IndexError) as e:
            last = LDAPError("%s: %s" % (host, e))
        finally:
            conn.close()
    raise last or LDAPError("nessun server configurato")
