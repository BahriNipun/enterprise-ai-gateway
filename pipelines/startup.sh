#!/usr/bin/env bash
set -euo pipefail
id=$1
[[ "$id" =~ ^sha256:[a-f0-9]{64}$ ]]
[[ "$(docker image inspect --format '{{.Id}}' "$id")" == "$id" ]]
network=$(docker network create --internal gateway-test)
cleanup() {
  docker rm -fv gateway-test-api gateway-test-db >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null
}
trap cleanup EXIT
password=$(openssl rand -hex 24)
key="sk-$(openssl rand -hex 24)"
docker run -d --name gateway-test-db --network "$network" \
  -e POSTGRES_PASSWORD="$password" postgres:16.4-alpine
timeout 60 bash -c 'until docker exec gateway-test-db pg_isready -h 127.0.0.1 -U postgres; do sleep 2; done'
docker run -d --read-only --tmpfs /tmp:rw,mode=1777,size=256m --name gateway-test-api --network "$network" \
  -e DATABASE_URL="postgresql://postgres:$password@gateway-test-db:5432/postgres" \
  -e LITELLM_MASTER_KEY="$key" -e LITELLM_LOCAL_MODEL_COST_MAP=True \
  -e QWEN_API_BASE=http://llm.inference.svc.cluster.local:8080/v1 -e QWEN_API_KEY=local \
  "$id" --config /app/qwen.yaml --port 4000
for attempt in {1..60}; do
  if docker exec gateway-test-api python -c '
import json, os, urllib.request as http
base = "http://127.0.0.1:4000"
http.urlopen(base + "/health/readiness", timeout=3)
request = http.Request(base + "/v1/models", headers={"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"]})
assert "qwen" in [m["id"] for m in json.load(http.urlopen(request, timeout=3))["data"]]
' 2>/dev/null; then
    docker exec -i gateway-test-api python - < "$BUILD_SOURCESDIRECTORY/scripts/smoke-test.py"
    exit 0
  fi
  [[ "$(docker inspect -f '{{.State.Running}}' gateway-test-api)" == true ]] || break
  sleep 3
done
docker logs --tail 80 gateway-test-api
exit 1
