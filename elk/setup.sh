#!/bin/bash
# Initialisation de la securite d'Elasticsearch (execute une fois par le service "setup")
set -euo pipefail
ES=http://elasticsearch:9200

req() { curl -sf -u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json' "$@"; }

echo "Attente d'Elasticsearch..."
until req "$ES/_cluster/health" >/dev/null; do sleep 5; done

echo "1/3 Mot de passe du compte kibana_system"
req -X POST "$ES/_security/user/kibana_system/_password" \
  -d "{\"password\":\"${KIBANA_PASSWORD}\"}" >/dev/null

echo "2/3 Role filebeat_writer (moindre privilege : ecrire dans filebeat-* uniquement)"
req -X PUT "$ES/_security/role/filebeat_writer" -d '{
  "cluster": ["monitor", "manage_ilm", "manage_index_templates", "read_pipeline"],
  "indices": [{
    "names": ["filebeat-*"],
    "privileges": ["create_doc", "view_index_metadata", "auto_configure", "manage"]
  }]
}' >/dev/null

echo "3/3 Compte filebeat_writer"
req -X PUT "$ES/_security/user/filebeat_writer" \
  -d "{\"password\":\"${FILEBEAT_PASSWORD}\",\"roles\":[\"filebeat_writer\"],\"full_name\":\"Filebeat - collecte des journaux\"}" >/dev/null

echo "Securite d'Elasticsearch configuree."
