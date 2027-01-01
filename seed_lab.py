"""Configurazione demo per il lab (zone LAN / outside, 4 reti, drop dimostrativi)."""
import engine


def lab_config():
    c = engine.default_config()
    c['zones'] = [
        {"name": "LAN", "type": "layer3", "interfaces": ["eth0"], "mgmt": {"ssh": False, "gui": False, "icmp": True, "sources": []}, "description": "Lato LAN (VLAN 101-104 dietro il core)"},
        {"name": "outside", "type": "layer3", "interfaces": ["eth5"], "mgmt": {"ssh": True, "gui": True, "icmp": True, "sources": []}, "description": "Verso core/internet"},
    ]
    c['addresses'] = [
        {"name": "net-VLAN101", "type": "ip-netmask", "value": "10.100.0.0/24", "description": "VLAN 101"},
        {"name": "net-VLAN102", "type": "ip-netmask", "value": "10.100.1.0/24", "description": "VLAN 102"},
        {"name": "net-VLAN103", "type": "ip-netmask", "value": "10.100.2.0/24", "description": "VLAN 103"},
        {"name": "net-VLAN104", "type": "ip-netmask", "value": "10.100.3.0/24", "description": "VLAN 104"},
    ]
    c['address_groups'] = [{"name": "LAN-nets", "members": ["net-VLAN101", "net-VLAN102", "net-VLAN103", "net-VLAN104"], "description": ""}]
    def rule(i, name, fz, src, tz, dst, svc, act, log, desc=""):
        return {"id": "r%d" % i, "name": name, "type": "universal", "from": fz, "source": src, "to": tz,
                "destination": dst, "service": svc, "action": act, "log": log, "disabled": False,
                "description": desc, "tags": []}
    c['rules'] = [
        rule(1, "DEMO-DROP-VLAN101", ["LAN"], ["net-VLAN101"], ["outside"], ["any"], ["any"], "drop", True, "Demo: VLAN 101 bloccata verso l'esterno"),
        rule(2, "DROP-RDP-OUT", ["LAN"], ["LAN-nets"], ["outside"], ["any"], ["rdp"], "drop", True, "RDP verso l'esterno bloccato"),
        rule(3, "LAN-to-outside", ["LAN"], ["LAN-nets"], ["outside"], ["any"], ["any"], "allow", False, "Uscita generica"),
    ]
    c['next_id'] = 4
    c['settings']['mgmt_sources'] = []
    return c
