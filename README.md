# FWLNX Manager

**Web interface to manage the iptables firewall of a Linux box, standalone or in an HA cluster.**

🇮🇹 [Leggi in italiano](README.it.md)

FWLNX Manager turns an AlmaLinux / RHEL machine into a firewall you manage from the browser: you group interfaces into
zones, write policies between zones, review what is about to change and press **Commit**. The program generates the
iptables and ipset rules, checks them and applies them. In a cluster it also keeps the other nodes aligned.

It is written with the Python standard library only, and the interface is plain JavaScript: no packages to download from
pip or npm, no external services.

> The web interface and the program messages are currently in Italian.

## Features

**Policies**
- Zones, addresses, services and groups; security policies read top to bottom, first match wins, drag and drop to reorder.
- Type `tcp/23` or `10.0.0.5` straight into a rule: the matching object is created for you.
- Source NAT, destination NAT and no-NAT rules in their own policy list.
- Static routes, applied with the commit and restored at boot.
- Hit counters and "last hit" for every rule.

**Safe changes**
- Draft and running configuration are separate: nothing touches the firewall until you commit.
- Every commit shows a preview, is validated, and goes through `iptables-restore --test` before being applied.
- Lockout check: a commit that would cut off your access to the GUI is rejected.
- History of the versions, comparison and restore.
- Import of existing iptables rules (`iptables-save` output or a script), with a report of what was converted.

**Traffic monitor**
- Connections logged through NFLOG into hourly SQLite files, with retention by days and disk space.
- Filters such as `(addr.src in 10.0.0.0/24) and (port.dst eq 443)`; click a value in the table to add it.

**High availability**
- Works on top of an existing Pacemaker / Corosync cluster; the installer detects nodes, HA interface and virtual IPs.
- Configuration, users and history are replicated over SSH, with a key limited to a single command.
- Only the node that holds the virtual IP can be edited. An optional spare node receives NAT and routes only.

**Access**
- HTTPS, local users (PBKDF2 password hashes) or Active Directory over LDAPS, with administrator and read-only roles.
- The service runs as an unprivileged user with the network capabilities it needs, not as root.
- Audit log of logins, changes and commits.

## Limits

IPv4 only. Rules work on addresses, protocols and ports: there is no application (layer 7) identification.

## Requirements

Designed for AlmaLinux 9 / RHEL 9, with Python 3.9 or later.

```bash
dnf install python3 iptables-nft ipset iproute openssl openssh-clients openssh-server
```

## Installation

> **Before you start.** The first commit replaces the whole `filter` table (and `nat`, if managed). If the firewall already
> has rules, import them first from **Device > Import / Export**. Disable firewalld, enable `net.ipv4.ip_forward`, and keep
> console access to the machine at hand.

Run as root from the source folder.

**Single machine** (`--bind` is the management IP)

```bash
bash install.sh master --bind <IP> [--port 8443]
```

**Cluster** (on the primary, then the secondary, then the spare node if there is one)

```bash
bash install.sh
bash install.sh add-key    # back on the primary, with the key printed by the secondary
```

**As an RPM** (needs `rpm-build`)

```bash
sh build-rpm.sh
dnf install ./dist/pafw-gui-1.0.0-1.el9.noarch.rpm
pafw-setup
```

The program is installed in `/configurazioni/pafw-gui` and asks for the admin password during setup. Then open
`https://<node IP>:8443` and make the first commit. The certificate is self-signed, so the browser shows a warning.

### HA switch from the GUI (optional)

Every cluster is put in standby in its own way, so the button that moves the virtual IP to another node runs **a script you
provide**. It is **not included**; without it, everything else works. To enable it, create this file on both GUI nodes:

`/configurazioni/pafw-gui/ha-switch`

The contract is simple:

- it is run as root with one argument, the name of the node to suspend;
- it puts that node in standby and then brings it back, within 180 seconds;
- it exits with `0` when done, `2` if it refuses to act, any other code on error. In the last two cases the last line it
  prints is shown as the reason;
- it must be executable, and the file and its folders must be owned by root and not writable by others.

A minimal example for Pacemaker, to be adapted to your cluster:

```bash
#!/bin/bash
set -e
trap 'pcs node unstandby "$1"' EXIT
pcs node standby "$1"
sleep 10
```

FWLNX Manager then checks on its own that the virtual IP has moved and that the node is back online (with `pcs`).

## Try it without touching the firewall

The end-to-end test starts the server on a temporary folder in dry-run mode and never touches iptables:

```bash
python3 -B selftest.py
```

## Project layout

| File | Purpose |
|---|---|
| `pafw.py` | web server, API and command line |
| `engine.py` | data model, validation and rule generation |
| `importer.py` | import of existing iptables rules |
| `logstore.py` | traffic log collection and search |
| `ldapauth.py` | Active Directory login |
| `cluster.py`, `setup_cluster.py`, `pafw-apply` | cluster detection and synchronisation |
| `pafw-haswitch`, `pafw-routes` | HA switch and static routes |
| `ui/` | web interface |
| `install.sh`, `pafw-gui.spec`, `build-rpm.sh` | installation and packaging |
| `seed_lab.py`, `selftest.py` | demo configuration and tests |

## License

Copyright (C) 2026-2027 VMarotti

FWLNX Manager is free software, released under the [GNU Affero General Public License](LICENSE), version 3. You can use, study, change and share it; if you distribute a modified version, or let others use
it over a network, you must make its source code available under the same license. It comes with no warranty.

Third-party material is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
