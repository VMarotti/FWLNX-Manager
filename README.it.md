# FWLNX Manager

**Interfaccia web per gestire il firewall iptables di una macchina Linux, singola o in cluster HA.**

🇬🇧 [Read in English](README.md)

FWLNX Manager trasforma una macchina AlmaLinux / RHEL in un firewall che si gestisce dal browser: raggruppi le interfacce
in zone, scrivi le policy tra una zona e l'altra, controlli cosa sta per cambiare e premi **Commit**. Il programma genera
le regole iptables e ipset, le verifica e le applica. In un cluster tiene allineati anche gli altri nodi.

Usa solo la libreria standard di Python e l'interfaccia è in JavaScript puro: nessun pacchetto da scaricare da pip o npm,
nessun servizio esterno.

## Funzioni

**Policy**
- Zone, indirizzi, servizi e gruppi; le policy di sicurezza si leggono dall'alto verso il basso, vale la prima che
  corrisponde e si riordinano trascinandole.
- Puoi scrivere `tcp/23` o `10.0.0.5` direttamente nella regola: l'oggetto viene creato da solo.
- NAT sorgente, NAT destinazione e regole no-NAT in un elenco separato.
- Rotte statiche, applicate con il commit e ripristinate all'avvio.
- Contatori e "ultimo hit" per ogni regola.

**Modifiche sicure**
- Bozza e configurazione attiva sono separate: nulla tocca il firewall finché non fai Commit.
- Ogni commit mostra un'anteprima, viene validato e passa da `iptables-restore --test` prima di essere applicato.
- Controllo anti-blocco: un commit che ti toglierebbe l'accesso alla GUI viene rifiutato.
- Storico delle versioni, confronto e ripristino.
- Importazione delle regole iptables esistenti (uscita di `iptables-save` o uno script), con un report di cosa è stato
  convertito.

**Monitor del traffico**
- Connessioni registrate via NFLOG in file SQLite orari, con conservazione per giorni e per spazio su disco.
- Filtri come `(addr.src in 10.0.0.0/24) and (port.dst eq 443)`; un clic su un valore della tabella lo aggiunge.

**Alta disponibilità**
- Si appoggia a un cluster Pacemaker / Corosync già esistente; l'installer rileva nodi, interfaccia HA e IP virtuali.
- Configurazione, utenti e storico sono replicati via SSH, con una chiave limitata a un solo comando.
- Si modifica solo dal nodo che ha l'IP virtuale. Un eventuale nodo di riserva riceve solo NAT e rotte.

**Accesso**
- HTTPS, utenti locali (password salvate con PBKDF2) o Active Directory via LDAPS, con ruoli amministratore e sola lettura.
- Il servizio gira con un utente senza privilegi e le sole capability di rete che gli servono, non come root.
- Registro di accessi, modifiche e commit.

## Limiti

Solo IPv4. Le regole lavorano su indirizzi, protocolli e porte: non c'è identificazione delle applicazioni (livello 7).

## Requisiti

Pensato per AlmaLinux 9 / RHEL 9, con Python 3.9 o successivo.

```bash
dnf install python3 iptables-nft ipset iproute openssl openssh-clients openssh-server
```

## Installazione

> **Prima di iniziare.** Il primo commit sostituisce l'intera tabella `filter` (e `nat`, se gestita). Se il firewall ha già
> delle regole, importale prima da **Device > Import / Export**. Disabilita firewalld, abilita `net.ipv4.ip_forward` e tieni
> a portata di mano l'accesso alla macchina da console.

Come root, dalla cartella dei sorgenti.

**Macchina singola** (`--bind` è l'IP di management)

```bash
bash install.sh master --bind <IP> [--port 8443]
```

**Cluster** (sul primario, poi sul secondario, poi sull'eventuale riserva)

```bash
bash install.sh
bash install.sh add-key    # di nuovo sul primario, con la chiave stampata dal secondario
```

**Come RPM** (serve `rpm-build`)

```bash
sh build-rpm.sh
dnf install ./dist/pafw-gui-1.0.0-1.el9.noarch.rpm
pafw-setup
```

Il programma va in `/configurazioni/pafw-gui` e chiede la password admin durante la configurazione. Poi apri
`https://<IP del nodo>:8443` e fai il primo commit. Il certificato è autofirmato, quindi il browser mostra un avviso.

### Switch HA dalla GUI (facoltativo)

Ogni cluster si mette in stand-by a modo suo, quindi il pulsante che sposta l'IP virtuale su un altro nodo esegue **uno
script che fornisci tu**. **Non è incluso**; senza, tutto il resto funziona. Per attivarlo crea questo file sui due nodi con
la GUI:

`/configurazioni/pafw-gui/ha-switch`

Le regole sono poche:

- viene eseguito come root con un solo argomento, il nome del nodo da sospendere;
- mette quel nodo in stand-by e poi lo riattiva, entro 180 secondi;
- esce con `0` se ha finito, `2` se rifiuta di procedere, un altro codice in caso di errore. Negli ultimi due casi l'ultima
  riga stampata viene mostrata come motivo;
- deve essere eseguibile, e il file e le sue cartelle devono essere di root e non scrivibili da altri.

Un esempio minimo per Pacemaker, da adattare al tuo cluster:

```bash
#!/bin/bash
set -e
trap 'pcs node unstandby "$1"' EXIT
pcs node standby "$1"
sleep 10
```

FWLNX Manager controlla poi da solo che l'IP virtuale si sia spostato e che il nodo sia tornato online (con `pcs`).

## Provarlo senza toccare il firewall

Il test completo avvia il server su una cartella temporanea in dry-run e non tocca mai le iptables:

```bash
python3 -B selftest.py
```

## Struttura del progetto

| File | A cosa serve |
|---|---|
| `pafw.py` | server web, API e riga di comando |
| `engine.py` | modello dati, validazione e generazione delle regole |
| `importer.py` | importazione di regole iptables esistenti |
| `logstore.py` | raccolta e ricerca del log traffico |
| `ldapauth.py` | accesso con Active Directory |
| `cluster.py`, `setup_cluster.py`, `pafw-apply` | rilevamento e sincronizzazione del cluster |
| `pafw-haswitch`, `pafw-routes` | switch HA e rotte statiche |
| `ui/` | interfaccia web |
| `install.sh`, `pafw-gui.spec`, `build-rpm.sh` | installazione e pacchetto |
| `seed_lab.py`, `selftest.py` | configurazione demo e test |

## Licenza

Copyright (C) 2026-2027 VMarotti

FWLNX Manager è software libero, rilasciato con la [GNU Affero General Public License](LICENSE), versione 3. Puoi usarlo, studiarlo, modificarlo e condividerlo; se distribuisci una versione modificata, o la
fai usare ad altri via rete, devi renderne disponibile il codice sorgente con la stessa licenza. Nessuna garanzia.

Il materiale di terzi è elencato in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
