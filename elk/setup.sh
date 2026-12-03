#!/bin/sh
# Prepara o Elasticsearch (template) e o Kibana (data view, período padrão e buscas salvas).
set -eu
ES=http://elasticsearch:9200
KB=http://kibana:5601
JSON='Content-Type: application/json'

echo "[setup] aguardando o Elasticsearch..."
until curl -fs "$ES/_cluster/health" >/dev/null; do sleep 3; done

echo "[setup] criando index template e índice vazio..."
curl -fsS -X PUT "$ES/_index_template/orion-events" -H "$JSON" -d '{
  "index_patterns": ["orion-events*"],
  "template": {"mappings": {
    "dynamic_templates": [{"strings_as_keywords": {"match_mapping_type": "string", "mapping": {"type": "keyword", "ignore_above": 1024}}}],
    "properties": {
      "@timestamp": {"type": "date"},
      "message": {"type": "text"},
      "source": {"properties": {"ip": {"type": "ip"}}},
      "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}}
    }}}
}' >/dev/null
curl -fsS -X PUT "$ES/orion-events" >/dev/null 2>&1 || true

echo "[setup] aguardando o Kibana (pode levar 1-2 minutos)..."
until curl -fs "$KB/api/status" | grep -q '"level":"available"'; do sleep 5; done

echo "[setup] criando data view e período padrão..."
curl -fsS -X POST "$KB/api/data_views/data_view" -H 'kbn-xsrf: true' -H "$JSON" -d '{
  "override": true,
  "data_view": {"id": "orion-events", "title": "orion-events", "name": "ORION — eventos", "timeFieldName": "@timestamp"}
}' >/dev/null
curl -fsS -X POST "$KB/api/data_views/default" -H 'kbn-xsrf: true' -H "$JSON" -d '{"data_view_id": "orion-events", "force": true}' >/dev/null
curl -fsS -X POST "$KB/api/kibana/settings" -H 'kbn-xsrf: true' -H "$JSON" -d '{
  "changes": {"timepicker:timeDefaults": "{\"from\":\"2026-06-08T00:00:00.000Z\",\"to\":\"2026-06-11T00:00:00.000Z\"}"}
}' >/dev/null

echo "[setup] importando buscas salvas (melhor esforço)..."
curl -fsS -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' \
  --form file=@/elk/saved-searches.ndjson >/dev/null || echo "[aviso] não foi possível importar as buscas salvas; use as consultas KQL do ORION.md"

echo "[setup] concluído."
