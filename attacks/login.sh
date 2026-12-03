#!/bin/sh
# Tentative de connexion au portail (gere le jeton CSRF).
# Usage : login.sh URL UTILISATEUR MOT_DE_PASSE [USER_AGENT]
# Affiche le code HTTP : 302 = succes, 401 = echec, 429 = adresse bloquee
URL="$1"; USER_NAME="$2"; PASSWORD="$3"
UA="${4:-Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0}"
JAR=$(mktemp)
TOKEN=$(curl -s -A "$UA" -c "$JAR" "$URL/login" \
  | grep -o 'name="csrf_token" value="[^"]*"' | cut -d'"' -f4)
curl -s -o /dev/null -w '%{http_code}' -A "$UA" -b "$JAR" -c "$JAR" \
  --data-urlencode "csrf_token=$TOKEN" \
  --data-urlencode "username=$USER_NAME" \
  --data-urlencode "password=$PASSWORD" \
  "$URL/login"
rm -f "$JAR"
