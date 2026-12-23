#!/bin/sh
# Start an agent and an nginx with the module together and wait until an attack is blocked on both rules,
# while a harmless request still gets through.
#   smoke-test.sh <agent image> <nginx image>
set -eu
agent_image=$1
nginx_image=$2

name=openappsec-smoke-$$
dir=$(mktemp -d)
clean() {
  docker rm -f -v "$name-agent" "$name-nginx" >/dev/null 2>&1 || true
  docker volume rm "$name-shm" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

mkdir "$dir/policy"
cat > "$dir/policy/local_policy.yaml" <<'EOF'
policies:
  default:
    mode: prevent-learn
    practices: [webapp]
    triggers: [log]
    custom-response: forbidden
  specific-rules:
    - host: "app.example.com"
      mode: prevent-learn
      practices: [webapp]
      triggers: [log]
      custom-response: forbidden
    # a rule that only detects: shows that rules are told apart by their host
    - host: "detect.example.com"
      mode: detect-learn
      practices: [webapp-detect]
      triggers: [log]
      custom-response: forbidden
practices:
  - name: webapp
    web-attacks:
      minimum-confidence: high
      override-mode: prevent-learn
  - name: webapp-detect
    web-attacks:
      minimum-confidence: high
      override-mode: detect-learn
log-triggers:
  - name: log
    appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: false}
    log-destination: {cloud: false, stdout: {format: json}}
custom-responses:
  - name: forbidden
    mode: response-code-only
    http-response-code: 403
EOF
cat > "$dir/nginx.conf" <<'EOF'
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
events {}
http {
  server {
    listen 80;
    location / { proxy_pass http://127.0.0.1:81; }
  }
  server {
    listen 127.0.0.1:81;
    location / { return 200 "ok"; }
  }
}
EOF
chmod -R a+rX "$dir"

docker volume create --driver local --opt type=tmpfs --opt device=tmpfs "$name-shm" >/dev/null
docker run -d --name "$name-agent" --ipc shareable -e autoPolicyLoad=true -e registered_server=NGINX \
  -v "$name-shm:/dev/shm/check-point" -v "$dir/policy:/ext/appsec" "$agent_image" >/dev/null
i=0
until docker exec "$name-agent" test -S /dev/shm/check-point/cp-nano-attachment-registration; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || { echo "the agent does not start:"; docker logs "$name-agent" 2>&1 | tail -n 40; exit 1; }
  sleep 1
done
docker run -d --name "$name-nginx" --ipc "container:$name-agent" -p 127.0.0.1::80 \
  -v "$name-shm:/dev/shm/check-point" -v "$dir/nginx.conf:/etc/nginx/nginx.conf:ro" "$nginx_image" >/dev/null
address=$(docker port "$name-nginx" 80 | head -n 1)
[ -n "$address" ] || { echo "nginx does not start:"; docker logs "$name-nginx" 2>&1 | tail -n 20; exit 1; }

status() {
  curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: $1" "http://$address$2" || true
}
attack="/search?id=1'%20OR%201=1--"
i=0
blocked=0
# five times in a row: nginx lets requests through until it has registered with the agent
while [ "$blocked" -lt 5 ]; do
  if [ "$(status app.example.com "$attack")" = 403 ] && [ "$(status other.example.net "$attack")" = 403 ]; then
    blocked=$((blocked + 1))
  else
    blocked=0
  fi
  i=$((i + 1))
  if [ "$i" -ge 90 ]; then
    echo "the attack is not blocked:"
    docker exec "$name-agent" open-appsec-ctl --status || true
    docker logs "$name-nginx" 2>&1 | tail -n 20
    exit 1
  fi
  sleep 1
done
for host in app.example.com other.example.net; do
  harmless=$(status "$host" "/search?id=1")
  [ "$harmless" = 200 ] || { echo "a harmless request to $host gets $harmless"; exit 1; }
done
detected=$(status detect.example.com "$attack")
[ "$detected" = 200 ] || { echo "an attack gets $detected on the rule that only detects"; exit 1; }
docker exec "$name-agent" open-appsec-ctl --status | grep -E "^(Version|AI model|Policy load)"
echo "attacks are blocked, harmless requests get through"
