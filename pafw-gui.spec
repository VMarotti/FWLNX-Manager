%global base /opt/fwlnx-manager
%global __os_install_post %{nil}
%global _binary_payload w9.gzdio

Name:           pafw-gui
Version:        1.0.0
Release:        1.el9
Summary:        FWLNX Manager - GUI per iptables su cluster HA
License:        AGPL-3.0-only AND MIT
BuildArch:      noarch
AutoReqProv:    no

Requires:       python3 >= 3.9
Requires:       iptables-nft
Requires:       ipset
Requires:       iproute
Requires:       openssl
Requires:       openssh-clients
Requires:       openssh-server
Requires(pre):  shadow-utils

%description
Interfaccia web per gestire le regole iptables del cluster firewall Linux:
zone, policy, NAT, rotte statiche, Monitor e sincronizzazione tra i nodi.
Dopo l'installazione eseguire pafw-setup su ogni nodo.

%install
src=%{_sourcedir}/pafw-gui
d=%{buildroot}%{base}
mkdir -p $d/ui %{buildroot}/usr/sbin
for f in engine.py cluster.py setup_cluster.py importer.py ldapauth.py logstore.py pafw.py seed_lab.py selftest.py README.md LICENSE THIRD_PARTY_NOTICES.md install.sh pafw-apply pafw-routes pafw-haswitch; do cp $src/$f $d/; done
for f in index.html app.js style.css favicon.svg; do cp $src/ui/$f $d/ui/; done
cat > %{buildroot}/usr/sbin/pafw-setup <<'WRAP'
#!/bin/sh
# configurazione di pafw-gui sul nodo (pafw-setup, poi sul primario pafw-setup add-key)
exec bash /opt/fwlnx-manager/install.sh "$@"
WRAP

%files
%dir %attr(0750,root,pafw) %{base}
%attr(0640,root,pafw) %{base}/engine.py
%attr(0640,root,pafw) %{base}/cluster.py
%attr(0640,root,pafw) %{base}/setup_cluster.py
%attr(0640,root,pafw) %{base}/importer.py
%attr(0640,root,pafw) %{base}/ldapauth.py
%attr(0640,root,pafw) %{base}/logstore.py
%attr(0750,root,pafw) %{base}/pafw.py
%attr(0640,root,pafw) %{base}/seed_lab.py
%attr(0640,root,pafw) %{base}/selftest.py
%attr(0640,root,pafw) %{base}/README.md
%attr(0640,root,pafw) %{base}/LICENSE
%attr(0640,root,pafw) %{base}/THIRD_PARTY_NOTICES.md
%attr(0750,root,root) %{base}/install.sh
%attr(0755,root,root) %{base}/pafw-apply
%attr(0755,root,root) %{base}/pafw-routes
%attr(0755,root,root) %{base}/pafw-haswitch
%dir %attr(0750,root,pafw) %{base}/ui
%attr(0640,root,pafw) %{base}/ui/index.html
%attr(0640,root,pafw) %{base}/ui/app.js
%attr(0640,root,pafw) %{base}/ui/style.css
%attr(0640,root,pafw) %{base}/ui/favicon.svg
%attr(0755,root,root) /usr/sbin/pafw-setup

%pre
# un'installazione precedente in un'altra cartella non va aggiornata: dati e regole resterebbero la'
u=/etc/systemd/system/pafw-rules.service
if [ -f "$u" ] && ! grep -qF 'ConditionPathExists=%{base}/data/running.v4' "$u"; then
  echo "pafw e' gia' installato in un'altra cartella: aggiornamento annullato, nulla e' stato modificato." >&2
  exit 1
fi
getent passwd pafw >/dev/null || useradd --system --user-group --no-create-home --home-dir %{base} --shell /sbin/nologin pafw
exit 0

%post
if [ "$1" -gt 1 ] || [ -s %{base}/pafw.conf ]; then
  # aggiornamento: configurazione, utenti, certificato e chiavi restano
  rm -rf %{base}/__pycache__
  [ -f /etc/systemd/system/pafw.service ] && bash %{base}/install.sh haswitch-units >/dev/null 2>&1 || true
  systemctl try-restart pafw.service >/dev/null 2>&1 || true
  echo "pafw-gui aggiornato. Fai un Commit dalla GUI per attivare la registrazione dei log. Se e' un cluster non ancora configurato, esegui: pafw-setup"
else
  echo "pafw-gui installato. Ora configura questo nodo con: pafw-setup"
fi
exit 0

%preun
if [ "$1" -eq 0 ]; then
  systemctl disable --now pafw.service pafw-haswitch.path pafw-logd.service >/dev/null 2>&1 || true
  systemctl disable pafw-rules.service pafw-routes.service >/dev/null 2>&1 || true
  rm -rf %{base}/__pycache__
fi
exit 0

%postun
if [ "$1" -eq 0 ]; then
  rm -f /etc/systemd/system/pafw.service /etc/systemd/system/pafw-rules.service /etc/systemd/system/pafw-routes.service /etc/systemd/system/pafw-haswitch.service /etc/systemd/system/pafw-haswitch.path /etc/systemd/system/pafw-logd.service
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo "pafw-gui rimosso. Le regole iptables attive NON sono state toccate, ma non verranno ripristinate al riavvio."
  echo "Dati e chiavi restano in %{base}, i log traffico in /var/log/pafw."
fi
exit 0
