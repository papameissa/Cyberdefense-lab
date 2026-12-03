#!/usr/bin/env bash
# Verifie que chaque attaque du scenario a bien ete detectee.
set -u
FAILS=0
sleep 5  # laisse le temps a Suricata d'ecrire ses alertes

EVE=$(docker exec soc-suricata cat /var/log/suricata/eve.json 2>/dev/null || true)
APPLOG=$(docker exec soc-portail cat /var/log/app/app.json 2>/dev/null || true)

sid() {
  if grep -q "\"signature_id\":$1," <<<"$EVE"; then echo "[OK]    Suricata : $2"
  else echo "[ECHEC] Suricata : $2 (sid $1 absent)"; FAILS=$((FAILS+1)); fi
}
app() {
  if grep -qE "\"action\": ?\"$1\"" <<<"$APPLOG"; then echo "[OK]    Application : $2"
  else echo "[ECHEC] Application : $2"; FAILS=$((FAILS+1)); fi
}

echo "== Detection des attaques =="
sid 1000001 "ping depuis Internet"
sid 1000002 "scan de ports"
sid 1000003 "injection SQL"
sid 1000004 "XSS"
sid 1000005 "outil d'attaque (User-Agent)"
sid 1000006 "force brute sur /login"
sid 1000007 "path traversal"
app login_failure "echecs de connexion journalises"
app login_blocked "adresse de l'attaquant bloquee"

echo
if [ "$FAILS" -gt 0 ]; then echo "$FAILS detection(s) manquante(s)."; exit 1; fi
echo "Toutes les attaques ont ete detectees."
