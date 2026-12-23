#!/bin/bash
# Block pages over HTTP/1 and HTTP/2, and for HEAD.
#   block-page-test.sh <agent image> <nginx image>
set -euo pipefail
agent_image=$1
nginx_image=$2

name=openappsec-page-$$
dir=$(mktemp -d)
clean() {
  docker rm -f -v "$name-agent" "$name-nginx" >/dev/null 2>&1 || true
  docker volume rm "$name-shm" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

mkdir "$dir/policy"
cat > "$dir/policy/local_policy.yaml" <<'EOF2'
policies:
  default: {mode: prevent-learn, practices: [webapp], triggers: [log], custom-response: page}
  specific-rules: []
practices:
  - name: webapp
    web-attacks: {minimum-confidence: high, override-mode: prevent-learn}
log-triggers:
  - name: log
    appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: false}
    log-destination: {cloud: false, stdout: {format: json}}
custom-responses:
  - {name: page, mode: block-page, http-response-code: 406, message-title: Own title, message-body: Own body}
EOF2
cat > "$dir/nginx.conf" <<'EOF2'
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
worker_processes 1;  # all requests in the same process
events {}
http {
  server {
    listen 80;
    http2 on;
    location / { proxy_pass http://127.0.0.1:81; }
  }
  server {
    listen 127.0.0.1:81;
    cp-nano-nginx-attachment off;
    location / { return 200 "ok"; }
  }
}
EOF2
cat > "$dir/test.py" <<'EOF2'
import re, socket, struct, sys, time

PORT = int(sys.argv[1])
ATTACK = "/search?id=1'%20OR%201=1--"
ID = rb"Incident Id: ([0-9a-f-]+)"
wrong = []

def check(what, ok, got):
    print("ok   " if ok else "WRONG", what, got)
    if not ok:
        wrong.append(what)

def http1(method, path):
    data = b""
    with socket.create_connection(("127.0.0.1", PORT), 10) as s:
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n".encode())
        while part := s.recv(65536):
            data += part
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split()[1]) if head else 0, head, body

def status(path):
    try:
        return http1("GET", path)[0]
    except OSError:
        return 0

def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload

def field(name, value):
    return b"\0" + bytes([len(name)]) + name.encode() + bytes([len(value)]) + value.encode()

class Attack2:
    """An attack over HTTP/2 from a client that takes this many bytes for now"""
    def __init__(self, window):
        self.socket = socket.create_connection(("127.0.0.1", PORT), 10)
        self.received, self.page = b"", b""
        self.socket.sendall(
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HI", 4, window)) + frame(8, 0, 0, MORE) +
            frame(1, 5, 1, field(":method", "GET") + field(":scheme", "http") + field(":path", ATTACK) +
                  field(":authority", "a.example.com")))

    def read_until(self, wanted, flag=0):
        """Read until a frame of this kind, with this flag"""
        while True:
            size = 9 + int.from_bytes(self.received[:3], "big")
            if len(self.received) < max(9, size):
                part = self.socket.recv(65536)
                if not part:
                    sys.exit("the connection is closed")
                self.received += part
                continue
            kind, flags, payload = self.received[3], self.received[4], self.received[9:size]
            self.received = self.received[size:]
            if kind == 0:
                self.page += payload
            if kind == wanted and flags & flag == flag:
                return

HEADERS, DATA, END = 1, 0, 1
MORE = struct.pack(">I", 5_000_000)
end, times = time.monotonic() + 60, 0
while times < 5:
    times = times + 1 if (status(ATTACK), status("/")) == (406, 200) else 0
    if time.monotonic() > end:
        sys.exit("the attack is not blocked")
    time.sleep(0.5)

code, head, body = http1("GET", ATTACK)
length = int(re.search(rb"(?i)content-length: (\d+)", head)[1])
check("GET: the whole page", code == 406 and len(body) == length and b"Own title" in body and b"Own body" in body, (code, len(body)))
code, head, body = http1("HEAD", ATTACK)
check("HEAD: the same length, but no page",
      code == 406 and not body and int(re.search(rb"(?i)content-length: (\d+)", head)[1]) == length, (code, len(body)))

slow = Attack2(0)
slow.read_until(HEADERS)  # its page is ready now, and waits
time.sleep(0.5)
early = len(slow.page)
fast = Attack2(1_000_000)
fast.read_until(DATA, END)
other = re.search(ID, fast.page)[1]
slow.socket.sendall(frame(8, 0, 1, MORE))
slow.read_until(DATA, END)
page = slow.page
own = re.search(ID, page)
event = own and own[1]
check("HTTP/2: two pages at the same time", not early and len(page) == length and event and event != other, (early, len(page), event, other))

sys.exit(bool(wrong))
EOF2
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
python3 -Iu "$dir/test.py" "${address##*:}" || {
  docker logs "$name-nginx" 2>&1 | tail -n 10; exit 1; }
