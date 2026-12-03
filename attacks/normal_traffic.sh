#!/usr/bin/env bash
# Trafic legitime d'un employe (pc1, 192.168.10.10) : sert de reference dans Kibana.
set -u
PC=clab-soc-pc1
URL="http://172.16.50.10:8000"
: "${PORTAL_USER:?Lance ce script via make (variables du fichier .env)}"
: "${PORTAL_PASSWORD:?Lance ce script via make (variables du fichier .env)}"

docker cp attacks/login.sh "$PC":/tmp/login.sh >/dev/null

for round in 1 2 3; do
  docker exec "$PC" curl -s -o /dev/null "$URL/"
  docker exec "$PC" curl -s -o /dev/null "$URL/recherche?q=planning"
  docker exec "$PC" curl -s -o /dev/null "$URL/recherche?q=conges"
  echo "Tour $round : connexion de l'employe -> HTTP $(docker exec "$PC" sh /tmp/login.sh "$URL" "$PORTAL_USER" "$PORTAL_PASSWORD")"
  sleep 1
done

# Une faute de frappe, puis la bonne saisie : comportement humain normal
echo "Faute de frappe -> HTTP $(docker exec "$PC" sh /tmp/login.sh "$URL" "$PORTAL_USER" "erreur")"
echo "Bonne saisie    -> HTTP $(docker exec "$PC" sh /tmp/login.sh "$URL" "$PORTAL_USER" "$PORTAL_PASSWORD")"
