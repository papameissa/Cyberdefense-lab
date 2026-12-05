#!/usr/bin/env bash
# Checks the network segmentation enforced by the firewall.
set -u
ATT=clab-soc-attacker; PC=clab-soc-pc1; DMZ=clab-soc-dmz
APP=172.16.50.10
FAILS=0

ok()      { if "${@:2}" >/dev/null 2>&1; then echo "[OK]    $1"; else echo "[ECHEC] $1"; FAILS=$((FAILS+1)); fi; }
blocked() { if "${@:2}" >/dev/null 2>&1; then echo "[ECHEC] $1"; FAILS=$((FAILS+1)); else echo "[OK]    $1"; fi; }

echo "== Segmentation reseau =="
ok      "Internet -> portail (8000) autorise"        docker exec $ATT curl -s -m 4 http://$APP:8000/health
blocked "Internet -> ping DMZ bloque"                docker exec $ATT ping -c 1 -W 2 $APP
blocked "Internet -> LAN interne bloque"             docker exec $ATT ping -c 1 -W 2 192.168.10.10
ok      "LAN -> portail (8000) autorise"             docker exec $PC  curl -s -m 4 http://$APP:8000/health
ok      "LAN -> ping DMZ autorise"                   docker exec $PC  ping -c 1 -W 2 $APP
ok      "LAN -> Internet autorise (sortie)"          docker exec $PC  ping -c 1 -W 2 203.0.113.66
blocked "DMZ -> LAN bloque (pas de rebond)"          docker exec $DMZ ping -c 1 -W 2 192.168.10.10

echo
if [ "$FAILS" -gt 0 ]; then echo "$FAILS test(s) en echec."; exit 1; fi
echo "Segmentation conforme."
