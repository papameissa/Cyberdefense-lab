#!/usr/bin/env bash
# Cree la vue de donnees et les regles de detection dans Kibana (a lancer via `make kibana-setup`)
set -u
KB=http://localhost:5601
: "${ELASTIC_PASSWORD:?Lance ce script via make (variables du fichier .env)}"

kb() { curl -s -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' "$@"; }

echo "Attente de Kibana..."
for _ in $(seq 1 60); do
  kb "$KB/api/status" | grep -q '"level":"available"' && break
  sleep 5
done

echo "1. Vue de donnees 'SOC - tous les journaux'"
kb -X POST "$KB/api/data_views/data_view" -d '{
  "override": true,
  "data_view": {"id": "soc-logs", "title": "filebeat-*", "name": "SOC - tous les journaux", "timeFieldName": "@timestamp"}
}' >/dev/null && echo "   OK"

# Regle de type "Elasticsearch query" : declenchee quand le nombre de resultats depasse un seuil
create_rule() {
  local id="$1" name="$2" query="$3" threshold="$4"
  local body
  body=$(cat <<EOF
{
  "name": "$name",
  "rule_type_id": ".es-query",
  "consumer": "stackAlerts",
  "schedule": {"interval": "1m"},
  "tags": ["soc"],
  "params": {
    "searchType": "esQuery",
    "index": ["filebeat-*"],
    "timeField": "@timestamp",
    "esQuery": $(printf '%s' "$query" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'),
    "size": 100,
    "threshold": [$threshold],
    "thresholdComparator": ">=",
    "timeWindowSize": 5,
    "timeWindowUnit": "m",
    "excludeHitsFromPreviousRun": true,
    "aggType": "count",
    "groupBy": "all"
  },
  "actions": []
}
EOF
)
  local result
  result=$(kb -X POST "$KB/api/alerting/rule/$id" -d "$body")
  if grep -q '"id"' <<<"$result"; then echo "   OK : $name"
  elif grep -q 'already exists\|409' <<<"$result"; then echo "   Deja presente : $name"
  else echo "   Echec : $name -> $result"; fi
}

echo "2. Regles de detection"
create_rule 5b1f0c2a-50c0-4000-8000-000000000001 "SOC - Force brute sur le portail" \
  '{"query":{"term":{"event.action":"login_failure"}}}' 5
create_rule 5b1f0c2a-50c0-4000-8000-000000000002 "SOC - Adresse bloquee apres echecs" \
  '{"query":{"term":{"event.action":"login_blocked"}}}' 1
create_rule 5b1f0c2a-50c0-4000-8000-000000000003 "SOC - Alerte Suricata" \
  '{"query":{"term":{"suricata.event_type":"alert"}}}' 1

echo
echo "Kibana : $KB  (Observability > Alerts, ou Stack Management > Rules)"
