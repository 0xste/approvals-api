#!/usr/bin/env bash
# Build the image and check it serves with every privilege removed.
set -euo pipefail
image=${1:-approvals-api:smoke}
docker build -q -t "$image" . >/dev/null
volume=$(docker volume create)
# The issuer is never contacted: nothing here sends a token.
id=$(docker run -d --read-only --cap-drop=ALL --security-opt=no-new-privileges -p 127.0.0.1::8080 \
  -v "$volume":/data -v "$PWD/examples/policies.json":/policies.json:ro \
  -e APPROVALS_AUTH_ISSUER=https://issuer.invalid -e APPROVALS_POLICY_FILE=/policies.json "$image")
trap 'docker logs "$id"; docker rm -f "$id" >/dev/null; docker volume rm "$volume" >/dev/null' EXIT
url="http://$(docker port "$id" 8080/tcp)/api/v1/user"
status=000
for _ in $(seq 50); do
  status=$(curl -s -o /dev/null -w '%{http_code}' "$url" || true)
  [ "$status" = 501 ] && break
  sleep 0.2
done
[ "$status" = 501 ] || { echo "status = $status, want 501" >&2; exit 1; }
# The new API can write its ledger and refuses callers without a token.
base=${url%/api/v1/user}
for check in "200 /v1/log/checkpoint" "401 /v1/approvals"; do
  got=$(curl -s -o /dev/null -w '%{http_code}' "$base${check#* }")
  [ "$got" = "${check% *}" ] || { echo "${check#* } = $got, want ${check% *}" >&2; exit 1; }
done
user=$(docker image inspect "$image" --format '{{.Config.User}}')
[ "$user" = 65532:65532 ] || { echo "user = $user, want 65532:65532" >&2; exit 1; }
echo ok
