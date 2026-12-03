#!/usr/bin/env python3
"""Controle de conformite des configurations reseau (routeurs FRR et pare-feu).

Execute en CI : si une regle n'est pas respectee, le pipeline echoue.
"""
import argparse
import ipaddress
import re
import sys
from pathlib import Path

WEAK_KEYS = {"cisco", "password", "admin", "123456", "changeme", "secret"}


def parse_interfaces(text):
    interfaces, current = {}, None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("interface "):
            current = line.split()[1]
            interfaces[current] = []
        elif line in ("exit", "!") and current:
            current = None
        elif current:
            interfaces[current].append(line)
    return interfaces


def check_router(text):
    errors = []
    if not re.search(r"^hostname \S+", text, re.M):
        errors.append("hostname absent")
    if not re.search(r"^\s*ospf router-id \S+", text, re.M):
        errors.append("router-id OSPF absent")
    for name, lines in parse_interfaces(text).items():
        if not any(l.startswith("ip ospf area") for l in lines):
            continue
        passive = "ip ospf passive" in lines
        addr = next((l.split()[2] for l in lines if l.startswith("ip address ")), None)
        # Regle 1 : seuls les liens point a point (/30, /31) peuvent parler OSPF
        if addr and not passive and ipaddress.ip_interface(addr).network.prefixlen < 30:
            errors.append(f"{name} : reseau {addr} non passif (un faux routeur pourrait s'y annoncer)")
        if passive:
            continue
        # Regle 2 : authentification MD5 obligatoire sur les liens OSPF actifs
        if "ip ospf authentication message-digest" not in lines:
            errors.append(f"{name} : OSPF sans authentification MD5")
        keys = [l.split()[-1] for l in lines if l.startswith("ip ospf message-digest-key")]
        if not keys:
            errors.append(f"{name} : cle MD5 manquante")
        for key in keys:
            if not 8 <= len(key) <= 16:
                errors.append(f"{name} : cle MD5 de {len(key)} caracteres (8 a 16 attendus)")
            if key.lower() in WEAK_KEYS:
                errors.append(f"{name} : cle MD5 trop faible")
    return errors


def check_firewall(text):
    errors = []
    for chain in ("INPUT", "FORWARD"):
        if f"iptables -P {chain} DROP" not in text:
            errors.append(f"politique {chain} differente de DROP")
    for line in (l.strip() for l in text.splitlines()):
        if line.startswith("iptables -A FORWARD") and line.endswith("-j ACCEPT"):
            if "ESTABLISHED" in line:
                continue
            if " -d " not in line and " -o " not in line:
                errors.append(f"regle trop large (ni destination ni interface de sortie) : {line}")
    return errors


def report(label, errors):
    print(f"[{'OK ' if not errors else 'ECHEC'}] {label}")
    for e in errors:
        print(f"        - {e}")
    return len(errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frr-dir", default="config/frr")
    parser.add_argument("--firewall", default="config/fw/firewall.sh")
    args = parser.parse_args()

    total = 0
    confs = sorted(Path(args.frr_dir).glob("*/frr.conf"))
    if not confs:
        print(f"Aucune configuration FRR trouvee dans {args.frr_dir}")
        return 2
    for conf in confs:
        total += report(f"routeur {conf.parent.name}", check_router(conf.read_text()))
    fw = Path(args.firewall)
    if fw.exists():
        total += report("pare-feu", check_firewall(fw.read_text()))

    print()
    if total:
        print(f"{total} probleme(s) de securite reseau : deploiement bloque.")
        return 1
    print("Configuration reseau conforme.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
