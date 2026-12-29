#!/bin/sh
# Start an agent and an nginx with the module together and wait until an attack is blocked on both rules,
# while a harmless request still gets through.
#   smoke-test.sh <agent image> <nginx image> [http3]
# With http3, the agent must also learn the host name of an HTTP/3 request, and a wrong address must get its page. This
# needs the nginx module of benerages/openappsec-attachment; the one of upstream does not pass the name on.
set -eu
agent_image=$1
nginx_image=$2
http3=${3:-}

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
    error_page 400 /page;
    location / { proxy_pass http://127.0.0.1:81; }
  }
  server {
    listen 127.0.0.1:81;
    cp-nano-nginx-attachment off;  # inspect each request only once
    location / { return 200 "ok"; }
  }
}
EOF
mkdir "$dir/tls"
if [ -n "$http3" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=h3.example.com \
    -keyout "$dir/tls/key.pem" -out "$dir/tls/cert.pem" 2>/dev/null
  sed -i 's#^    listen 80;#&\n    listen 443 quic; listen 443 ssl;\n    ssl_certificate /tls/cert.pem; ssl_certificate_key /tls/key.pem;#' "$dir/nginx.conf"
fi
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
  -v "$name-shm:/dev/shm/check-point" -v "$dir/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$dir/tls:/tls:ro" "$nginx_image" >/dev/null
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
docker exec "$name-nginx" sh -c 'nginx -t 0>/tmp/stdin 2>/dev/null && [ ! -s /tmp/stdin ]' ||
  { echo "nginx -t fails or writes to its input"; exit 1; }
if [ -n "$http3" ]; then
  curl_image=alpine/curl-http3@sha256:b0cb55696adcaf5714958926a28ce78a5fa72f6a4aa8df2ec5b72f1cde8038e3
  answer=$(docker run --rm --network "container:$name-nginx" --entrypoint curl "$curl_image" \
    -sk -m 10 --http3-only --resolve h3.example.com:443:127.0.0.1 -o /dev/null -w '%{http_version} %{http_code}' \
    "https://h3.example.com$attack") || true
  [ "$answer" = "3 403" ] || { echo "an attack over HTTP/3 gets: $answer"; exit 1; }
  i=0
  until docker logs "$name-agent" 2>&1 | grep -q '"httpHostName": *"h3.example.com"'; do
    i=$((i + 1))
    [ "$i" -lt 20 ] || { echo "the event of the HTTP/3 request has no host name:"
      docker logs "$name-agent" 2>&1 | grep -o '"httpHostName": *"[^"]*"' | sort | uniq -c; exit 1; }
    sleep 1
  done
  answer=$(docker run --rm --network "container:$name-nginx" --entrypoint curl "$curl_image" \
    -sk -m 10 --http3-only --path-as-is --resolve h3.example.com:443:127.0.0.1 -w ' %{http_version} %{http_code}' \
    "https://h3.example.com/%zz") || true
  [ "$answer" = "ok 3 400" ] || { echo "a wrong address over HTTP/3 gets: $answer"; exit 1; }
fi
docker exec "$name-agent" open-appsec-ctl --status | grep -E "^(Version|AI model|Policy load)"
echo "attacks are blocked, harmless requests get through"
