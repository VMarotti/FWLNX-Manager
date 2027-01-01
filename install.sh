#!/bin/bash
# Installazione di pafw (FWLNX Manager) in /opt/fwlnx-manager   (v1.0.0)
#   ./install.sh                 rileva il cluster e installa il ruolo giusto di QUESTO nodo (primario/secondario/riserva)
#   ./install.sh add-key         autorizza la chiave di un altro nodo GUI (la chiede a video)
#   Opzioni: --yes (accetta i valori rilevati)  --port N  --node NOME  --no-systemd
#   Senza cluster (una sola macchina):  ./install.sh master --bind <IP> [--port N]  |  ./install.sh peer
# Reinstallabile sopra una versione precedente: config, dati, certificato e chiavi restano.
# Il servizio gira come utente "pafw" (non root) con le sole capability CAP_NET_ADMIN e CAP_NET_RAW.
set -euo pipefail

BASE="${PAFW_HOME:-/opt/fwlnx-manager}"
AUTH="${PAFW_AUTHORIZED_KEYS:-/root/.ssh/authorized_keys}"
SRC="$(cd "$(dirname "$0")" && pwd)"
# nome del comando da suggerire a video: diverso se installato da RPM
if [ "$SRC" = "$BASE" ] && command -v pafw-setup >/dev/null 2>&1; then CMD="pafw-setup"; else CMD="bash install.sh"; fi
MODE="${1:-cluster}"
case "$MODE" in --*) MODE=cluster;; *) shift || true;; esac
BIND=""; PORT=8443; SYSTEMD=1; YES=""; NODE_ARG=""; NODE=""; ROLE=""; VIPS=""; NODE_IP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --bind) BIND="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --node) NODE_ARG="$2"; shift 2;;
    --yes) YES="--yes"; shift;;
    --no-systemd) SYSTEMD=0; shift;;
    *) echo "Opzione sconosciuta: $1"; exit 1;;
  esac
done
case "$MODE" in cluster|master|peer|add-key|haswitch-units) ;; *) echo "Uso: $0 [--yes] | $0 add-key | $0 master --bind <IP> | $0 peer"; exit 1;; esac
[ "$(id -u)" = "0" ] || { echo "Esegui come root"; exit 1; }

add_keys() {
  # legge chiavi pubbliche dei nodi GUI (una per riga, riga vuota per finire) e le limita al solo pafw-apply
  local line n=0
  mkdir -p "$(dirname "$AUTH")"; chmod 700 "$(dirname "$AUTH")"; touch "$AUTH"; chmod 600 "$AUTH"
  while true; do
    printf 'Chiave (Invio a vuoto per finire): '
    IFS= read -r line || break
    [ -n "$line" ] || break
    line="ssh-${line#*ssh-}"
    if ! printf '%s' "$line" | grep -Eq '^ssh-(ed25519|rsa) [A-Za-z0-9+/=]{40,}( [A-Za-z0-9_.@-]+)?$'; then
      echo "  non sembra una chiave pubblica (deve iniziare con ssh-ed25519): riprova"; continue
    fi
    if grep -qF "$(printf '%s' "$line" | awk '{print $2}')" "$AUTH"; then echo "  gia' presente"; continue; fi
    [ -z "$(tail -c1 "$AUTH")" ] || echo >> "$AUTH"
    echo "command=\"$BASE/pafw-apply\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding $line" >> "$AUTH"
    n=$((n+1)); echo "  autorizzata (puo' eseguire SOLO pafw-apply)"
  done
  command -v restorecon >/dev/null 2>&1 && restorecon -R "$(dirname "$AUTH")" 2>/dev/null || true
}
if [ "$MODE" = "add-key" ]; then add_keys; exit 0; fi

# un'installazione precedente in un'altra cartella non va sovrascritta: dati e regole resterebbero la'
OLD=/etc/systemd/system/pafw-rules.service
if [ "$SYSTEMD" = "1" ] && [ -f "$OLD" ] && ! grep -qF "ConditionPathExists=$BASE/data/running.v4" "$OLD"; then
  echo "pafw e' gia' installato in un'altra cartella (vedi $OLD): mi fermo, non ho modificato nulla."; exit 1
fi

haswitch_units() {
  # switch HA dalla GUI: la GUI (senza privilegi) crea un file di richiesta, systemd lancia come root lo script del cluster
  cat > /etc/systemd/system/pafw-haswitch.service <<UNIT
[Unit]
Description=pafw - switch HA richiesto dalla GUI

[Service]
Type=oneshot
ExecStart=$BASE/pafw-haswitch
TimeoutStartSec=240
UNIT
  cat > /etc/systemd/system/pafw-haswitch.path <<UNIT
[Unit]
Description=pafw - attende le richieste di switch HA dalla GUI

[Path]
PathExists=$BASE/data/haswitch.request
Unit=pafw-haswitch.service

[Install]
WantedBy=multi-user.target
UNIT
  # log traffico su disco (/var/log/pafw): servizio separato, con il solo privilegio per leggere NFLOG
  cat > /etc/systemd/system/pafw-logd.service <<UNIT
[Unit]
Description=pafw - salva su disco il log traffico
After=local-fs.target

[Service]
User=pafw
Group=pafw
# solo netlink netfilter (NFLOG): l'unico privilegio richiesto
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
ExecStart=$(command -v python3) $BASE/pafw.py logd
Environment=PAFW_HOME=$BASE
Environment=PAFW_CONF=$BASE/pafw.conf
LogsDirectory=pafw
LogsDirectoryMode=0750
# anello degli ultimi eventi (salvataggio su disco spento): in memoria, resta ai riavvii del servizio
RuntimeDirectory=pafw-logd
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
Restart=always
RestartSec=5
Nice=5
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelModules=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
UNIT
  # una richiesta rimasta li' da prima non deve far partire uno switch
  rm -f "$BASE/data/haswitch.request"
  systemctl daemon-reload
  systemctl enable --now pafw-haswitch.path >/dev/null 2>&1
  systemctl enable pafw-logd.service >/dev/null 2>&1
  systemctl restart pafw-logd.service >/dev/null 2>&1 || true
}

# usato dall'aggiornamento RPM sui nodi con la GUI: aggiunge solo i servizi dello switch HA
if [ "$MODE" = "haswitch-units" ]; then haswitch_units; exit 0; fi

IPR="$(command -v iptables-restore || true)"
[ -n "$IPR" ] || { echo "iptables-restore non trovato (dnf install iptables-nft)"; exit 1; }
command -v ipset >/dev/null || { echo "ipset mancante (dnf install ipset): serve per le liste grandi di indirizzi"; exit 1; }

TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
if [ "$MODE" = "cluster" ]; then
  command -v python3 >/dev/null || { echo "python3 mancante"; exit 1; }
  python3 -B "$SRC/setup_cluster.py" --out "$TMPD/cluster.json" --env "$TMPD/env" $YES ${NODE_ARG:+--node "$NODE_ARG"}
  . "$TMPD/env"
  if [ "$ROLE" = "spare" ]; then MODE=peer; else MODE=master; BIND=0.0.0.0; fi
  CLUSTER=1
else
  CLUSTER=0
fi

if [ "$MODE" = "master" ]; then
  [ -n "$BIND" ] || { echo "Serve --bind <IP-di-management>: la GUI NON deve ascoltare su tutte le interfacce"; exit 1; }
  command -v python3 >/dev/null || { echo "python3 mancante"; exit 1; }
  python3 -c 'import sys; sys.exit(0 if sys.version_info>=(3,9) else 1)' || { echo "Serve Python >= 3.9"; exit 1; }
  command -v openssl >/dev/null || { echo "openssl mancante"; exit 1; }
  command -v ssh-keygen >/dev/null || { echo "ssh-keygen mancante (dnf install openssh-clients)"; exit 1; }
fi

SVC=pafw
if [ "$MODE" = "master" ]; then
  echo "== Utente di servizio"
  id "$SVC" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$BASE" --shell /sbin/nologin "$SVC"
  # aggiornamento da v0.1: il servizio girava come root
  systemctl stop pafw.service 2>/dev/null || true
fi

echo "== Directory"
mkdir -p "$BASE/data/history" "$BASE/tls" "$BASE/ssh"
chmod 755 "$(dirname "$BASE")" 2>/dev/null || true
chmod 700 "$BASE/data" "$BASE/tls" "$BASE/ssh"

if [ "$MODE" = "master" ]; then
  echo "== File applicazione"
  mkdir -p "$BASE/ui"
  for f in engine.py cluster.py setup_cluster.py importer.py ldapauth.py logstore.py pafw.py seed_lab.py selftest.py README.md; do [ "$SRC" = "$BASE" ] || install -m 640 "$SRC/$f" "$BASE/$f"; done
  for f in index.html app.js style.css favicon.svg; do [ "$SRC" = "$BASE" ] || install -m 644 "$SRC/ui/$f" "$BASE/ui/$f"; done
  chmod 750 "$BASE/pafw.py"

  if [ ! -f "$BASE/pafw.conf" ]; then
    cat > "$BASE/pafw.conf" <<CONF
{
  "bind": "$BIND",
  "port": $PORT,
  "data_dir": "$BASE/data",
  "tls_cert": "$BASE/tls/cert.pem",
  "tls_key": "$BASE/tls/key.pem",
  "ssh_key": "$BASE/ssh/id_ed25519",
  "session_minutes": 30,
  "dry_run": false,
  "insecure_http": false
}
CONF
    chmod 640 "$BASE/pafw.conf"
  else
    echo "   pafw.conf esiste gia'"
  fi
  if [ "$CLUSTER" = "1" ]; then
    python3 - "$BASE/pafw.conf" "$NODE" <<'PY'
import json, sys
p, node = sys.argv[1], sys.argv[2]
c = json.load(open(p))
first = not c.get('node')
c.update(node=node, bind='0.0.0.0')
json.dump(c, open(p, 'w'), indent=2)
# prima installazione in cluster: il certificato va rigenerato con i VIP
if first:
    import os
    for k in ('tls_cert', 'tls_key'):
        if c.get(k) and os.path.exists(c[k]):
            os.rename(c[k], c[k] + '.precedente')
PY
  fi

  if [ ! -f "$BASE/tls/cert.pem" ]; then
    echo "== Certificato TLS autofirmato (3 anni)"
    HN="$(hostname)"
    if [ "$CLUSTER" = "1" ]; then
      SAN="DNS:$HN"
      for ip in $VIPS $(ip -4 -o addr show | awk '$2!="lo"{split($4,a,"/"); print a[1]}'); do
        case ",$SAN," in *",IP:$ip,"*) ;; *) SAN="$SAN,IP:$ip";; esac
      done
    else SAN="DNS:$HN,IP:$BIND"; fi
    openssl req -x509 -newkey rsa:3072 -nodes -days 1095 -subj "/CN=$HN" \
      -addext "subjectAltName=$SAN" \
      -keyout "$BASE/tls/key.pem" -out "$BASE/tls/cert.pem" 2>/dev/null
    chmod 600 "$BASE/tls/key.pem"
  fi

  if [ ! -f "$BASE/ssh/id_ed25519" ]; then
    echo "== Chiave SSH per il push ai peer"
    ssh-keygen -q -t ed25519 -N "" -C "pafw@$(hostname)" -f "$BASE/ssh/id_ed25519"
  fi

  # il secondario riceve utenti e configurazione dal primario
  if [ ! -s "$BASE/data/users.json" ] && [ "$ROLE" != "secondary" ]; then
    echo "== Utente admin"
    PAFW_HOME="$BASE" PAFW_CONF="$BASE/pafw.conf" python3 "$BASE/pafw.py" passwd admin --role admin
  fi
fi

if [ "$CLUSTER" = "1" ] && [ "$MODE" = "master" ]; then
  echo "== Configurazione iniziale del cluster (zona HA + management)"
  PAFW_HOME="$BASE" PAFW_CONF="$BASE/pafw.conf" python3 -B "$BASE/pafw.py" cluster-init "$TMPD/cluster.json"
fi

for f in pafw-apply pafw-routes pafw-haswitch; do
  [ "$SRC" = "$BASE" ] || install -m 755 "$SRC/$f" "$BASE/$f"
  chown root:root "$BASE/$f"
done

if [ "$MODE" = "master" ]; then
  echo "== Permessi (codice root:pafw sola lettura; dati/chiavi/TLS solo utente pafw)"
  chown root:"$SVC" "$BASE"
  chmod 750 "$BASE"
  for f in engine.py cluster.py setup_cluster.py importer.py ldapauth.py logstore.py pafw.py seed_lab.py selftest.py README.md pafw.conf; do chown root:"$SVC" "$BASE/$f"; chmod 640 "$BASE/$f"; done
  chmod 750 "$BASE/pafw.py"
  rm -rf "$BASE/__pycache__"
  chown -R root:"$SVC" "$BASE/ui"; chmod -R u=rwX,g=rX,o= "$BASE/ui"
  chown -R "$SVC":"$SVC" "$BASE/data" "$BASE/tls" "$BASE/ssh"
  chmod 700 "$BASE/data" "$BASE/tls" "$BASE/ssh"
fi

if [ "$CLUSTER" = "1" ]; then
  if [ "$ROLE" = "spare" ]; then
    printf 'nodo di riserva: solo NAT e rotte, mai regole di filtro\n' > "$BASE/NO-RULES"
  else
    rm -f "$BASE/NO-RULES"
  fi
fi

# apre subito il traffico HA tra i nodi, anche se sono attive regole precedenti: serve alla prima sincronizzazione.
# E' una regola solo in memoria: il primo commit la sostituisce con quelle definitive della zona HA.
if [ "$CLUSTER" = "1" ] && [ "$MODE" = "master" ] && [ -n "$HA_IF" ]; then
  for ip in $PEER_IPS; do
    iptables -C INPUT -i "$HA_IF" -s "$ip/32" -j ACCEPT 2>/dev/null || iptables -I INPUT -i "$HA_IF" -s "$ip/32" -j ACCEPT
  done
fi

if [ "$SYSTEMD" = "1" ]; then
  echo "== Servizi systemd"
  cat > /etc/systemd/system/pafw-rules.service <<UNIT
[Unit]
Description=pafw - ripristino ruleset iptables all'avvio
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target
ConditionPathExists=$BASE/data/running.v4

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/bin/sh -c '[ -s $BASE/data/running.ipset ] && ipset restore -exist < $BASE/data/running.ipset'
ExecStart=$IPR $BASE/data/running.v4

[Install]
WantedBy=multi-user.target
UNIT
  # rotte statiche gestite da pafw: riapplicate all'avvio (sul master come utente pafw, sul peer come root)
  if [ "$MODE" = "master" ]; then RT_USER="User=$SVC
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN"; else RT_USER=""; fi
  cat > /etc/systemd/system/pafw-routes.service <<UNIT
[Unit]
Description=pafw - ripristino rotte statiche all'avvio
After=network-online.target
Wants=network-online.target
ConditionPathExists=$BASE/data/routes.managed

[Service]
Type=oneshot
RemainAfterExit=yes
$RT_USER
ExecStart=$BASE/pafw-routes restore

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable pafw-rules.service pafw-routes.service >/dev/null 2>&1
  if [ "$MODE" = "master" ]; then
    cat > /etc/systemd/system/pafw.service <<UNIT
[Unit]
Description=pafw - FWLNX Manager (GUI firewall)
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC
Group=$SVC
SupplementaryGroups=systemd-journal
ExecStartPre=+/bin/sh -c 'touch /run/xtables.lock && chmod 666 /run/xtables.lock'
ExecStart=$(command -v python3) $BASE/pafw.py serve
Environment=PAFW_HOME=$BASE
Environment=PAFW_CONF=$BASE/pafw.conf
Restart=on-failure
RestartSec=3
# nessun privilegio tranne netfilter/ipset (NET_RAW serve alla libreria ipset di iptables)
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths=$BASE/data $BASE/ssh

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable pafw.service >/dev/null 2>&1
    haswitch_units
    systemctl restart pafw.service
    sleep 1
    systemctl --no-pager --lines=3 status pafw.service || true
  fi
fi

echo
echo "================ FATTO ================"
if [ "$CLUSTER" = "1" ]; then
  echo "Nodo: $NODE   ruolo: $ROLE"
  if [ "$ROLE" != "primary" ]; then
    echo
    echo ">>> Incolla la CHIAVE del nodo primario$([ "$ROLE" = spare ] && echo " e quella del secondario")."
    if [ -z "$YES" ]; then add_keys; else echo "    (con --yes: lancia poi '$CMD add-key')"; fi
  fi
  if [ "$MODE" = "master" ]; then
    echo
    echo "CHIAVE di questo nodo (da incollare negli altri):"
    echo "  $(cat "$BASE/ssh/id_ed25519.pub")"
    if [ "$ROLE" = "secondary" ]; then
      echo
      echo "Ora torna sul PRIMARIO e autorizza questa chiave con:  $CMD add-key"
    fi
    echo
    echo "GUI:  https://<IP del nodo>:$PORT"
    echo "      (dal VIP solo se lo abiliti in Device > Management)"
    [ "$ROLE" = "primary" ] && echo "Utente admin. Fai il PRIMO COMMIT: apre il traffico HA e applica il management."
  fi
  grep -qsi '^PermitRootLogin[[:space:]]\+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf && echo "  [!] PermitRootLogin no: la sync tra nodi richiede 'prohibit-password'"
elif [ "$MODE" = "master" ]; then
  echo "GUI:  https://$BIND:$PORT   (utente admin)"
  echo
  echo "Su OGNI peer (dopo 'install.sh peer'), in /root/.ssh/authorized_keys, UNA riga:"
  echo "command=\"$BASE/pafw-apply\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding $(cat "$BASE/ssh/id_ed25519.pub")"
else
  echo "Nodo peer pronto: $BASE/pafw-apply (root)."
fi
if [ "$MODE" = "master" ]; then
  echo "Certificato autofirmato: il browser mostrera' un avviso, e' normale."
  echo "Controlli prima del primo commit:"
  systemctl is-active --quiet firewalld 2>/dev/null && echo "  [!] firewalld e' ATTIVO: disabilitalo (systemctl disable --now firewalld) altrimenti confligge"
  [ "$(cat /proc/sys/net/ipv4/ip_forward)" = "1" ] || echo "  [!] net.ipv4.ip_forward = 0: abilitalo per il forwarding tra zone"
  echo "  - Il PRIMO commit sostituisce l'intera tabella filter (e nat, se la attivi in Setup): se il firewall ha gia' regole usa prima Device > Import / Export"
  echo "  - Il commit e' immediato: per tornare indietro usa Device > Config Audit (Load) e poi Commit"
fi
exit 0
