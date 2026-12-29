#!/bin/bash
# Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.
#
# The nginx module with peer.c in place of oas-agent, and behind.c or frames.c as the server behind. No C++ agent is needed.
#   run.sh <nginx image> [case...]
# Without names, all cases run. Each case has a new nginx and a new peer. PROTOCOLS in the environment chooses the
# protocols of the cases that have more than one, "1 2 3" without it. NAME is the beginning of the names of the containers.
# With the image of ../module/Dockerfile.asan, each report of AddressSanitizer is a failure, and their folder is kept.
# nginx does not free everything at its end, so a report about that only counts if it names the decider.
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: run.sh <nginx image> [case...]"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
label=${NAME:-decider-test}-$$
dir=$(mktemp -d)
clean() {
  containers=$(docker ps -aq --filter "label=$label")
  if [ -n "$containers" ]; then
    # shellcheck disable=SC2086
    docker rm -f -v $containers >/dev/null 2>&1 || true
  fi
  docker network rm "$label" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

cc -std=c11 -Wall -Wextra -Werror -O2 -static "$here/peer.c" "$here/../../ngx_cp_decider_ring.c" \
  "$here/../../ngx_cp_observer_ring.c" -o "$dir/peer" -pthread
cc -std=c11 -Wall -Wextra -Werror -O2 -static "$here/behind.c" -o "$dir/behind" -pthread
cc -std=c11 -Wall -Wextra -Werror -O2 -static "$here/frames.c" -o "$dir/frames" -pthread
# It works in nginx with any libc, so it is linked with none
cc -std=c11 -Wall -Wextra -Werror -O2 -ffreestanding -fno-stack-protector -fPIC -shared -nostdlib \
  "$here/late.c" -o "$dir/late.so"
mkdir "$dir/tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=a.example.com \
  -keyout "$dir/tls/key.pem" -out "$dir/tls/cert.pem" 2>/dev/null
mkdir "$dir/data"
head -c 1048576 /dev/urandom > "$dir/data/chunk"
chmod -R a+rX "$dir"
docker network create --label "$label" "$label" >/dev/null

cat > "$dir/driver.py" <<'EOF2'
import array, collections, concurrent.futures, itertools, os, re, shlex, socket, subprocess, sys, threading, time
import urllib.parse, zlib

DIR, LABEL, NGINX_IMAGE = sys.argv[1:4]
WANTED = sys.argv[4:]
CURL_IMAGE = "alpine/curl-http3@sha256:b0cb55696adcaf5714958926a28ce78a5fa72f6a4aa8df2ec5b72f1cde8038e3"
PROTOCOLS = os.environ.get("PROTOCOLS", "1 2 3").split()
START, HEADERS, BODY, END, DONE, COUNTERS, VERDICT = "8005", "1", "2", "8004", "8002", "8006", "9001"
ENDED, FURTHER = 4, 16
COUNTED = ("passed", "blocked", "down_connect", "down_lost", "down_full", "down_timeout", "refused_length", "aborted")
UUID = r"[0-9a-f]{8}-0000-4000-8000-[0-9a-f]{12}"

class Failure(Exception):
    pass

def check(condition, *what):
    if not condition:
        raise Failure(" ".join(str(w) for w in what)[:3000])

def until(seconds, what, function):
    """Wait until the function gives something true, and return it"""
    end = time.monotonic() + seconds
    while True:
        result = function()
        if result:
            return result
        check(time.monotonic() < end, "not within", seconds, "s:", what)
        time.sleep(0.05)

def docker(*arguments, fails=False, timeout=120):
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, errors="replace", timeout=timeout)
    if not fails:
        check(result.returncode == 0, "docker", *arguments, "\n", result.stderr)
    return result

IS_ASAN = "ASAN_OPTIONS" in docker("image", "inspect", NGINX_IMAGE, "--format", "{{json .Config.Env}}").stdout
ASAN_DIR = os.path.join(os.getcwd(), "asan-reports-" + LABEL.rsplit("-", 1)[1])
if IS_ASAN:
    os.mkdir(ASAN_DIR)
    os.chmod(ASAN_DIR, 0o777)

def report_options():
    """Each container has a folder for its reports, because their names have only the number of the process"""
    if not IS_ASAN:
        return []
    folder = os.path.join(ASAN_DIR, str(len(os.listdir(ASAN_DIR))))
    os.mkdir(folder)
    os.chmod(folder, 0o777)
    # The library of late.c comes before the one of AddressSanitizer
    return ["-v", f"{folder}:/asan", "-e",
            "ASAN_OPTIONS=halt_on_error=0:suppress_equal_pcs=0:detect_odr_violation=0:verify_asan_link_order=0:"
            "log_path=/asan/report"]

class Container:
    count = 0

    def __init__(self, role, image, *options, command=(), memory="256m"):
        Container.count += 1
        self.name = f"{LABEL}-{Container.count}-{role}"
        self.log = os.path.join(DIR, self.name)
        with open(self.log + ".out", "wb") as out, open(self.log + ".err", "wb") as err:
            self.process = subprocess.Popen(
                ["docker", "run", "--rm", "--name", self.name, "--label", LABEL, "--network", LABEL,
                 "--memory", memory, "--memory-swap", memory, "--tmpfs", "/tmp:exec", *options, image, *command],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)

    def running(self):
        return self.process.poll() is None

    def read(self, kind="err"):
        with open(f"{self.log}.{kind}", errors="replace") as file:
            return file.read()

    def signal(self, name):
        docker("kill", "--signal", name, self.name)

    def remove(self):
        if self.running():
            docker("rm", "-f", "-v", self.name, fails=True)
            self.process.wait(60)

# ---------------------------------------------------------------- peer

Message = collections.namedtuple("Message", "at connection session kind fields headers earlier")

class Peer(Container):
    def __init__(self, folder, mode="answer", name="socket", other=None):
        command = [mode, f"/run/oas/{name}"] + ([f"/run/oas/{other}"] if other else [])
        super().__init__("peer", NGINX_IMAGE, "-v", f"{DIR}/peer:/peer:ro", "-v", f"{folder}:/run/oas",
                         "--entrypoint", "/peer", command=command)
        until(30, "the peer starts", lambda: "ready" in self.read())

    def messages(self, only=None):
        """All messages, or only those of a kind"""
        result = []
        for line in self.read("out").split("\n")[:-1]:
            at, connection, session, kind, *rest = line.split(" ")
            if only not in (None, kind):
                continue
            pairs = [part.split("=", 1) for part in rest]
            headers = [v.split(":", 1) for k, v in pairs if k == "header"]
            earlier = [urllib.parse.unquote(v) for k, v in pairs if k == "earlier"]
            result.append(Message(int(at), int(connection), int(session), kind, dict(pairs), headers, earlier))
        return result

    def sessions(self, text):
        """The messages of each session whose URI has this text, in the order of their start"""
        result = {}
        for message in self.messages():
            key = message.connection, message.session
            if message.kind == START and text in message.fields["uri"]:
                result[key] = []
            if key in result:
                result[key].append(message)
        return list(result.values())

    def finished(self, text, count=1):
        """Wait until so many sessions have their done message"""
        def ready():
            sessions = self.sessions(text)
            return sessions if len(sessions) >= count and all(s[-1].kind == DONE for s in sessions) else None
        sessions = until(20, f"{count} sessions of {text} are done", ready)
        check(len(sessions) == count, "there are", len(sessions), "sessions and not", count)
        return sessions

    def began(self):
        """For each connection, the number of the process"""
        return {int(number): int(process) for number, process in
                re.findall(r"connection (\d+) began .*pid=(\d+)", self.read())}

    def ended(self, side="the module"):
        return self.read().count(f"ended by {side}")

    def counters(self):
        """The sum of the last counters of each worker"""
        processes = self.began()
        last = {processes[m.connection]: m.fields for m in self.messages(COUNTERS)}
        return {name: sum(int(fields[name]) for fields in last.values()) for name in ("sessions", "open", *COUNTED)}

def kinds(session):
    return [message.kind for message in session]

def done(session):
    return tuple(int(session[-1].fields[name]) for name in ("flags", "verdict", "status"))

# ---------------------------------------------------------------- nginx

RUST = "waf_engine rust; waf_tag lab;"
OFF = "cp-nano-nginx-attachment off;"
BEHIND = "proxy_pass http://behind:8080;"

def configuration(http="", server="", location=RUST, more="", timeout="3s", workers=1, connections=512):
    return f"""
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
worker_processes {workers};
error_log /dev/stderr notice;
events {{ worker_connections {connections}; }}
http {{
  waf_agent_socket /run/oas/socket; waf_agent_timeout {timeout};
  {http}
  log_format short "$status $request_uri";
  access_log /dev/stdout short;
  client_body_temp_path /tmp/bodies; client_max_body_size 0; proxy_read_timeout 300s;
  server {{
    listen 80; listen 443 quic; listen 443 ssl; http2 on;
    server_name a.example.com;
    ssl_certificate /tls/cert.pem; ssl_certificate_key /tls/key.pem;
    {server}
    location = /ready {{ access_log off; return 200; }}
    location / {{ {location} {BEHIND} }}
    {more}
  }}
}}
"""

class Nginx(Container):
    def __init__(self, folder, conf, options=(), memory=None):
        path = os.path.join(folder, "nginx.conf")
        with open(path, "w") as file:
            file.write(conf)
        os.chmod(path, 0o644)
        super().__init__(
            "nginx", NGINX_IMAGE, "-p", "127.0.0.1::80", "-v", f"{path}:/etc/nginx/nginx.conf:ro",
            "-v", f"{folder}:/run/oas", "-v", f"{DIR}/tls:/tls:ro", *report_options(), *options,
            memory=memory or ("1536m" if IS_ASAN else "1g"))
        self.curl_container, self.lock = None, threading.Lock()
        address = until(30, "nginx starts", lambda: docker("port", self.name, "80", fails=True).stdout)
        self.port = int(address.split("\n")[0].rsplit(":", 1)[1])
        until(30, "nginx answers", self.answers)

    def answers(self):
        try:
            return self.request("/ready")[0] == 200
        except (OSError, Failure):
            return False

    def connect(self, seconds=30):
        s = socket.create_connection(("127.0.0.1", self.port), seconds)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return s

    def request(self, path, peer=None, method="GET", headers=(), body=b"", length=None, seconds=30):
        """One request on a new connection: status, headers and content. With length, the body can be shorter"""
        fields = ["Host: a.example.com", "Connection: close", *headers]
        if peer is not None:
            fields.append(f"X-Peer: {peer}")
        if body or length is not None:
            fields.append(f"Content-Length: {len(body) if length is None else length}")
        with self.connect(seconds) as s:
            s.sendall("\r\n".join([f"{method} {path} HTTP/1.1", *fields, "", ""]).encode() + body)
            return read_answer(s)

    def curl_target(self, protocol):
        with self.lock:
            self.start_curl()
        url = "https://a.example.com" if protocol == "3" else "http://a.example.com"
        how = {"1": "--http1.1", "2": "--http2-prior-knowledge", "3": "--http3-only"}[protocol]
        return url, [how, "--resolve", "a.example.com:443:127.0.0.1", "--resolve", "a.example.com:80:127.0.0.1"]

    def start_curl(self):
        if self.curl_container is None:
            pull(CURL_IMAGE)
            name = self.name + "-curl"
            docker("run", "-d", "--rm", "--name", name, "--label", LABEL, "--network", f"container:{self.name}",
                   "-v", f"{DIR}/data:/data:ro", "--tmpfs", "/tmp:exec",
                   "--memory", "256m", "--memory-swap", "256m", "--entrypoint", "sleep", CURL_IMAGE, "100000")
            self.curl_container = name

    def upload(self, protocol, path, peer, body, method="POST", with_length=True, seconds=60, headers=()):
        """A request with a Body, over one of the protocols: status, headers and content"""
        fields = [f"X-Peer: {peer}", *headers]
        if protocol != "1":
            url, same = self.curl_target(protocol)
            if with_length:
                fields.append(f"Content-Length: {body.length}")
            wanted = [part for field in fields for part in ("-H", field)]
            command = shlex.join(["curl", "-ski", "-m", str(seconds), *same, *wanted, "-X", method, "-T", "-", url + path])
            result = docker("exec", self.curl_container, "sh", "-c", f"{body.shell()} 2>/dev/null | {command}",
                            fails=True, timeout=seconds + 30)
            check(result.stdout.startswith("HTTP/"), "curl ends with", result.returncode, result.stdout)
            return split_answer(result.stdout.replace("\r\n", "\n").replace("\n", "\r\n").encode())
        fields.append(f"Content-Length: {body.length}" if with_length else "Transfer-Encoding: chunked")
        with self.connect(seconds) as s:
            head = "\r\n".join([f"{method} {path} HTTP/1.1", "Host: a.example.com", "Connection: close", *fields, "", ""])
            s.sendall(head.encode())

            def send():
                try:
                    for part in body.parts():
                        s.sendall(part if with_length else b"%x\r\n%b\r\n" % (len(part), part))
                    if not with_length:
                        s.sendall(b"0\r\n\r\n")
                except OSError:
                    pass # the answer came before the end
            sender = threading.Thread(target=send, daemon=True)
            sender.start()
            return read_answer(s)

    def curl(self, protocol, path, peer="", *options, seconds=20, beside=None):
        """The same with curl over one of the protocols. beside is a second request at the same time on the connection"""
        url, same = self.curl_target(protocol)
        command = ["curl", "-ski", "-m", str(seconds), *same, "-H", f"X-Peer: {peer}", *options, url + path]
        if beside:
            command += ["-Z", "--next", "-sk", *same, "-H", f"X-Peer: {beside[1]}", url + beside[0]]
        result = docker("exec", self.curl_container, *command, fails=True)
        if result.returncode != 0 or beside:
            return result.returncode, [], b""
        return split_answer(result.stdout.replace("\r\n", "\n").replace("\n", "\r\n").encode())

    def statuses(self, path):
        """The status of each request with this address in the access log"""
        return [int(line.split(" ")[0]) for line in self.read("out").split("\n") if line.endswith(" " + path)]

    def workers(self):
        processes = docker("exec", self.name, "sh", "-c",
                           "for p in /proc/[0-9]*; do echo $p $(tr '\\0' ' ' < $p/cmdline); done").stdout
        return re.findall(r"/proc/(\d+) nginx: worker process *$", processes, re.M)

    def remove(self):
        if self.curl_container is not None:
            docker("rm", "-f", self.curl_container, fails=True)
        super().remove()

with open(os.path.join(DIR, "data", "chunk"), "rb") as file:
    CHUNK = file.read()

class Body:
    """A body of a beginning, so many bytes of CHUNK over and over, and an end. It is made while it is sent"""
    numbers = itertools.count(1) # each thread gets another one

    def __init__(self, begin=b"", size=0, end=b"", pieces=1, pause=0, pause_at_end=0):
        self.begin, self.size, self.end, self.pieces, self.pause, self.pause_at_end = begin, size, end, pieces, pause, pause_at_end
        self.length = len(begin) + size + len(end)

    def middle(self):
        for at in range(0, self.size, len(CHUNK)):
            yield CHUNK[:self.size - at]

    def crc(self):
        crc = zlib.crc32(self.begin)
        for part in self.middle():
            crc = zlib.crc32(part, crc)
        return zlib.crc32(self.end, crc)

    def parts(self):
        if self.begin:
            yield self.begin
        if self.pieces > 1:
            middle = b"".join(self.middle())
            step = -(-len(middle) // self.pieces)
            for at in range(0, len(middle), step):
                yield middle[at:at + step]
                time.sleep(self.pause)
        else:
            yield from self.middle()
        if self.end:
            yield self.end
        time.sleep(self.pause_at_end)

    def shell(self):
        """The commands that write the same in the container of curl"""
        number = next(Body.numbers)
        name = os.path.join(DIR, "data", str(number))
        for kind, content in (("begin", self.begin), ("end", self.end)):
            with open(f"{name}.{kind}", "wb") as file:
                file.write(content)
            os.chmod(file.name, 0o644)
        inside = f"/data/{number}"
        # head of this container is slow, so it only makes the last part
        whole = f"for i in $(seq {self.size // len(CHUNK)}); do cat /data/chunk; done; head -c {self.size % len(CHUNK)} /data/chunk"
        if self.pieces > 1:
            step = -(-self.size // self.pieces)
            whole = f"{{ {whole}; }} > /tmp/{number}; for i in $(seq 0 {self.pieces - 1}); do " \
                    f"dd if=/tmp/{number} bs={step} skip=$i count=1; sleep {self.pause}; done"
        return f"{{ cat {inside}.begin; {whole}; cat {inside}.end; sleep {self.pause_at_end}; }}"

def multipart(size, last="value", **options):
    """A form with a field, a file and one more field"""
    begin = (b'--limit\r\nContent-Disposition: form-data; name="first"\r\n\r\nvalue\r\n--limit\r\nContent-Disposition: form-data; '
             b'name="file"; filename="photo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n')
    end = f'\r\n--limit\r\nContent-Disposition: form-data; name="last"\r\n\r\n{last}\r\n--limit--\r\n'.encode()
    return Body(begin, size, end, **options)

FORM = ["Content-Type: multipart/form-data; boundary=limit"]

def pull(image):
    if docker("image", "inspect", image, fails=True).returncode != 0:
        docker("pull", "-q", image, timeout=600)

def read_answer(s):
    """Reads one answer. nginx can keep the connection for some seconds if it has not got the whole body"""
    data = b""
    while part := s.recv(65536):
        data += part
        head, separator, content = data.partition(b"\r\n\r\n")
        length = re.search(rb"\r\ncontent-length: (\d+)", head, re.I)
        if separator and length and len(content) >= int(length[1]):
            break
    return split_answer(data)

def ask_again(s, path, peer):
    """One request on a connection that stays open"""
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: {peer}\r\n\r\n".encode())
    return read_answer(s)

def frame(kind, flags, content, stream=1):
    """A frame of HTTP/2"""
    return len(content).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + content

def begin_stream(s, path, peer, body, is_whole):
    """A connection of HTTP/2 with one request, in one piece. The fields of its head are not compressed"""
    fields = (":method", "POST"), (":scheme", "http"), (":authority", "a.example.com"), (":path", path), ("x-peer", peer)
    head = b"".join(b"\x10" + b"".join(bytes([len(text)]) + text.encode() for text in field) for field in fields)
    pieces = [body[at:at + 16384] for at in range(0, len(body), 16384)]
    pieces = [frame(0, int(is_whole and i == len(pieces)), piece) for i, piece in enumerate(pieces, 1)]
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, b"", 0) + frame(1, 4, head) + b"".join(pieces))

def read_stream(s, is_whole):
    """The status of the answer in a stream, and the number with that nginx ends the stream if the client has not"""
    data, status = b"", None
    while True:
        while len(data) < 9 or len(data) < 9 + int.from_bytes(data[:3], "big"):
            part = s.recv(65536)
            check(part, "the connection was closed after the status", status)
            data += part
        length, kind, flags = int.from_bytes(data[:3], "big"), data[3], data[4]
        content, data = data[9:9 + length], data[9 + length:]
        if kind == 1:
            # The status is the first field. nginx takes 200 from the table, and writes others with three digits
            digits = re.search(rb"\x48\x03(\d{3})", content)
            status = int(digits[1]) if digits else 200 if b"\x88" in content[:4] else None
        if kind == 3:
            return status, int.from_bytes(content, "big")
        if is_whole and kind in (0, 1) and flags & 1:
            return status, None

def split_answer(data):
    head, separator, content = data.partition(b"\r\n\r\n")
    check(separator, "there is no answer:", data)
    lines = head.decode("latin-1").split("\r\n")
    headers = [(name.lower(), value) for name, value in (line.split(": ", 1) for line in lines[1:])]
    return int(lines[0].split()[1]), headers, content

def value_of(headers, name):
    """The value of a header that is there at most once"""
    found = [value for key, value in headers if key == name]
    check(len(found) <= 1, "the header", name, "is there", len(found), "times")
    return found[0] if found else None

current = []

class Setup:
    """A new peer and a new nginx"""
    count = 0

    def __init__(self, conf=None, mode="answer", other=None, options=(), memory=None):
        Setup.count += 1
        self.folder = os.path.join(DIR, f"case{Setup.count}")
        os.mkdir(self.folder)
        os.chmod(self.folder, 0o755)
        self.peer = Peer(self.folder, mode, other=other) if mode else None
        self.nginx = Nginx(self.folder, conf or configuration(), options, memory)
        current.append(self)

    def finish(self):
        """Ends nginx as a reload does. Each worker writes its last counters, and they have to add up"""
        self.nginx.signal("QUIT")
        self.nginx.process.wait(40)
        if self.peer is None:
            return None
        until(10, "the connections end", lambda: self.peer.ended() + self.peer.ended("the peer") == len(self.peer.began()))
        check(self.peer.running(), "the peer has ended:", self.peer.read()[-300:])
        counters = self.peer.counters()
        check(counters["open"] == 0 and counters["sessions"] == sum(counters[name] for name in COUNTED),
              "the counters are", counters)
        return counters

    def finish_with(self, **expected):
        """The counters that are not named have to be 0"""
        counters = self.finish()
        expected["sessions"] = sum(expected.values())
        check(counters == {name: expected.get(name, 0) for name in counters}, "the counters are", counters)

    def remove(self):
        self.nginx.remove()
        if self.peer is not None:
            self.peer.remove()

def together(function, arguments, threads=50):
    with concurrent.futures.ThreadPoolExecutor(threads) as pool:
        return list(pool.map(lambda argument: function(*argument), arguments))

def behind_got(path, count=1):
    """What the server behind had at the end of each request with this address: bytes, if it is complete, and the CRC-32"""
    def ready():
        found = re.findall(rf" end {re.escape(path)} bytes=(\d+) complete=(\d) crc=(\d+)$", behind.read("out"), re.M)
        return found if len(found) >= count else None
    return [tuple(int(value) for value in found) for found in until(20, f"the end of {path} at the server", ready)]

def body_of(session):
    """What the peer got: the bytes of all pieces, and the CRC-32 if the end came"""
    end = [m for m in session if m.kind == END]
    return sum(int(m.fields["length"]) for m in session if m.kind == BODY), int(end[0].fields["crc"]) if end else None

def crc(data):
    return zlib.crc32(data)

def behind_saw(path):
    """If a request with this address came to the server behind"""
    return re.search(rf" begin \S+ {re.escape(path)}$", behind.read("out"), re.M) is not None

def timed(function, *arguments, **options):
    begin = time.monotonic()
    result = function(*arguments, **options)
    return time.monotonic() - begin, result

# ---------------------------------------------------------------- cases

def nginx_t(http, server="", location=""):
    folder = os.path.join(DIR, "directives")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "nginx.conf")
    with open(path, "w") as file:
        file.write("load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so; events {} "
                   f"http {{ {http} server {{ {server} location / {{ {location} }} }} }}")
    result = docker("run", "--rm", "--label", LABEL, "--memory", "512m", "--memory-swap", "512m", *report_options(),
                    "-v", f"{path}:/etc/nginx/nginx.conf:ro", "--entrypoint", "nginx", NGINX_IMAGE, "-t", fails=True)
    return result.returncode == 0, result.stderr

def wrong_directives_are_refused():
    path = "waf_agent_socket /run/oas/agent.sock; "
    right = [
        (path, "", ""), (path, "", "waf_engine rust;"), (path + "waf_engine rust;", "", ""), (path, "waf_engine rust;", ""),
        (path + "waf_engine cpp;", "waf_engine cpp;", "waf_engine cpp;"), ("", "", "waf_engine cpp;"),
        ("waf_agent_socket /" + "a" * 106 + ";", "", "waf_engine rust;"),
        ("", "", "waf_engine rust; } } " + path + "server { location / {"),
        (path + "waf_agent_timeout 100ms;", "", ""), (path + "waf_agent_timeout 60s;", "", ""), ("waf_agent_timeout 1m;", "", ""),
        ("waf_agent_down pass;", "waf_agent_down block;", "waf_agent_down pass;"),
        (path + "waf_observer_socket /run/oas/agent.sock; waf_observer on;", "", "waf_engine rust;"),
    ]
    wrong = [
        ("", "", "waf_engine rust;"), ("", "waf_engine rust;", ""), ("waf_engine rust;", "", ""),
        ("waf_agent_socket agent.sock;", "", ""), ('waf_agent_socket "";', "", ""), (path + path, "", ""),
        ("waf_agent_socket /" + "a" * 107 + ";", "", ""), ("", path, ""), ("", "", path),
        ("waf_agent_timeout 99ms;", "", ""), ("waf_agent_timeout 60001ms;", "", ""), ("waf_agent_timeout 0;", "", ""),
        ("waf_agent_timeout x;", "", ""), ("waf_agent_timeout 1s; waf_agent_timeout 1s;", "", ""),
        ("", "waf_agent_timeout 1s;", ""),
        (path, "", "waf_engine go;"), (path, "", "waf_engine;"), (path, "", "waf_engine rust; waf_engine rust;"),
        ("", "", "waf_agent_down on;"), ("", "", "waf_agent_down pass; waf_agent_down pass;"),
    ]
    for lines, expected in ((right, True), (wrong, False)):
        for line in lines:
            accepted, text = nginx_t(*line)
            check(accepted == expected, line, "is", "accepted" if accepted else "refused", text)
            check("off" not in text, line, "gives a warning", text)

def a_warning_names_the_location():
    path, rust = "waf_agent_socket /run/oas/agent.sock; ", "waf_engine rust;"
    # Lines of nginx.conf, and the locations that a warning names, each with the line of its waf_engine
    for line, expected in (
        ((path, "", f"\n\n{rust}\n{OFF}\n"), [("/", 3)]), ((path, "", f"{OFF}\n{rust}\n"), [("/", 2)]),
        ((path + OFF, "", rust), [("/", 1)]), ((path, OFF, rust), [("/", 1)]),
        ((path, "", rust + OFF + "location /a/ { location /a/b/ {} }"), [("/", 1)]),
        ((path, "", rust + OFF + "\nlocation /a/ {" + rust + "}"), [("/", 1), ("/a/", 2)]),
        ((path + rust, "", "} location ~ ^/x\\.y$ {\n" + rust + OFF + "} location @z {" + OFF), [(r"^/x\.y$", 2)]),
        ((path + rust, "", OFF), []), ((path + rust, OFF, ""), []), ((path + rust + OFF, "", ""), []),
        ((path, rust + OFF, ""), []), ((path, rust, OFF + "location /a/ { cp-nano-nginx-attachment on; }"), []),
    ):
        accepted, text = nginx_t(*line)
        found = sorted(warning for warning in text.split("\n") if warning.startswith("nginx: [warn]"))
        wanted = sorted(f'"waf_engine rust" in /etc/nginx/nginx.conf:{number} has no effect in location "{name}", '
                        'because "cp-nano-nginx-attachment" is off there' for name, number in expected)
        check(accepted and len(found) == len(wanted) and all(w in f for f, w in zip(found, wanted)), line, "gives", text)

def the_messages_have_their_fields():
    setup = Setup(configuration(http="large_client_header_buffers 8 64k;", workers=2, timeout="2500ms"))
    nginx, peer = setup.nginx, setup.peer
    check(until(10, "both workers connect", lambda: len(peer.began()) == 2) and "timeout=2500" in peer.read(), peer.read())
    check(nginx.request("/a%20b?x=1", headers=["X-Test: one two", "Empty:"])[0] == 200, "it does not pass")
    session, = peer.finished("/a%2520b")
    check(kinds(session) == [START, HEADERS, END, VERDICT, DONE] or kinds(session) == [START, HEADERS, VERDICT, END, DONE],
          "the kinds are", kinds(session))
    start, headers = session[:2]
    expected = {"flags": "0", "protocol": "HTTP/1.1", "method": "GET", "host": "a.example.com", "listening_port": "80",
                "uri": "/a%2520b?x%3D1", "parsed_host": "a.example.com", "parsed_uri": "/a%20b", "tag": "lab"}
    check(expected.items() <= start.fields.items(), "the start is", start.fields)
    check(re.fullmatch(r"[0-9.]+", start.fields["client_address"]) and int(start.fields["client_port"]) > 0, start.fields)
    check(headers.fields["last"] == "1" and [n for n, _ in headers.headers] == ["Host", "Connection", "X-Test", "Empty"]
          and headers.headers[2][1] == "one%20two" and headers.headers[3][1] == "", "the headers are", headers)
    check(done(session) == (ENDED, 1, 200), "done is", done(session))

    # 10 headers and 32 KiB in a packet, and a larger one alone
    many = [f"X-{i}: {'v' * 3000}" for i in range(15)] + ["X-Large: " + "l" * 40000] + ["X-Last: 1"] * 9
    status = nginx.request("/many", headers=many)[0]
    check(status == 200, "many headers give", status)
    packets = [m for m in peer.finished("/many")[0] if m.kind == HEADERS]
    check([len(p.headers) for p in packets] == [10, 7, 1, 9] and [p.fields["last"] for p in packets] == list("0001"),
          "the packets have", [len(p.headers) for p in packets])

    # A request without any header has one packet all the same, and one with a body has no end after its head
    with nginx.connect() as s:
        s.sendall(b"GET /old HTTP/1.0\r\n\r\n")
        check(read_answer(s)[0] == 200, "it does not pass")
    packets = [m for m in peer.finished("/old")[0] if m.kind == HEADERS]
    check(len(packets) == 1 and not packets[0].headers, "the packets are", packets)
    check(nginx.request("/body", method="POST", body=b"abc")[0] == 200, "an early pass does not pass")
    session, = peer.finished("/body")
    check(kinds(session) == [START, HEADERS, VERDICT, DONE] and session[0].fields["flags"] == "2" and
          done(session) == (0, 1, 200), "the messages are", session)
    check(re.search(r" end /body bytes=3 complete=1", behind.read("out")), "the body is not at the server")
    setup.finish_with(passed=4)

def a_blocked_head_needs_no_body():
    setup = Setup()
    nginx = setup.nginx
    for path, headers in (("/upload/1", ["Expect: 100-continue"]), ("/upload/2", [])):
        body = b"" if headers else b"a" * 10
        status, _, content = nginx.request(
            path, "head=block; status=406", method="POST", headers=headers, length=100000, body=body)
        check(status == 406 and content == b"", "the answer is", status, content)
        check(not behind_saw(path), "the server behind got the request")
        session, = setup.peer.finished(path)
        check(kinds(session) == [START, HEADERS, VERDICT, DONE] and done(session) == (0, 2, 406), "the messages are", session)
    # Without a body, the connection can be used again
    with nginx.connect() as s:
        for i in range(3):
            s.sendall(f"GET /again/{i} HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: head=block; form=1; text=t{i}\r\n\r\n".encode())
            data = b""
            while b"</html>" not in data:
                part = s.recv(65536)
                check(part, "the connection was closed")
                data += part
            check(data.startswith(b"HTTP/1.1 403") and f"<p>t{i}</p>".encode() in data, "the answer is", data)
    setup.finish()

def each_form_over_each_protocol():
    setup = Setup()
    nginx, peer = setup.nginx, setup.peer
    count = 0
    for protocol in PROTOCOLS:
        def ask(name, what, *options):
            nonlocal count
            count += 1
            path = f"/form/{protocol}/{name}"
            status, headers, content = nginx.curl(protocol, path, "head=block; " + what, *options)
            session, = peer.finished(path)
            event = next(m.fields["id"] for m in session if m.kind == VERDICT)
            check(nginx.statuses(path) == [status], "the log has", nginx.statuses(path), "and not", status)
            check(done(session) == (ENDED, 2, status), "done is", done(session), "and the status is", status)
            check(not behind_saw(path), "the server behind got the request")
            return status, headers, content.decode(), event

        status, headers, content, event = ask("status", "")
        check(status == 403 and content == "" and value_of(headers, "content-length") == "0" and
              value_of(headers, "x-event-id") == event, protocol, status, headers, content)
        status, headers, content, event = ask("no-id", "flags=0")
        check(status == 403 and value_of(headers, "x-event-id") is None, protocol, status, headers)
        status, headers, content, event = ask("low", "status=100")
        check(status == 403, "a status below 200 gives", status)

        status, headers, content, event = ask("page", "form=1; status=406", "-H", "Accept-Language: de-CH,en;q=0.9")
        check(status == 406 and value_of(headers, "content-type") == "text/html; charset=utf-8" and
              value_of(headers, "cache-control") == "no-store" and value_of(headers, "x-event-id") == event and
              int(value_of(headers, "content-length")) == len(content.replace("\r\n", "\n").encode()),
              protocol, status, headers, len(content))
        check(f"<dd>{event}</dd>" in content and "<h1>Diese Anfrage wurde gesperrt</h1>" in content and
              content.rstrip().endswith("</html>"), content)
        length = value_of(headers, "content-length")
        status, headers, content, event = ask("own", "form=1; title=T%3C; text=Own text; flags=0")
        check(status == 403 and "<h1>T&lt;</h1><p>Own text</p>" in content and value_of(headers, "x-event-id") is None,
              protocol, headers, content)
        status, headers, content, event = ask("head", "form=1; status=406", "-I", "-H", "Accept-Language: de")
        check(status == 406 and content == "" and value_of(headers, "content-length") == length, protocol, headers, content)

        for i, (address, flags, expected) in enumerate((
                ("https://b.example.com/x", 0, "https://b.example.com/x"),
                ("https://b.example.com/x", 2, "https://b.example.com/x?event-id=ID"),
                ("https://b.example.com/x?a=1#f", 3, "https://b.example.com/x?a=1&event-id=ID#f"),
                ("/x#f?", 2, "/x?event-id=ID#f?"),
                ("/a%0D%0AX-Other: 1", 3, None), ("/a%7F", 0, None), ("", 2, None))):
            status, headers, content, event = ask(f"redirect/{i}", f"form=2; status=307; location={address}; flags={flags}")
            check(status == 307 and content == "" and
                  value_of(headers, "location") == (expected and expected.replace("ID", event)) and
                  value_of(headers, "x-other") is None and (value_of(headers, "x-event-id") == event) == bool(flags & 1),
                  protocol, status, headers, content)
        status, headers, content, event = ask("retry", "status=429; retry=17")
        check(status == 429 and value_of(headers, "retry-after") == "17", protocol, status, headers)
    setup.finish_with(blocked=count)

def a_request_without_a_body_takes_either_step():
    setup = Setup()
    for i, (peer, status, verdict) in enumerate((
            ("head=pass", 200, 1), ("head=block", 403, 2), ("head=none; end=pass", 200, 1), ("head=none; end=block", 403, 2),
            ("head=go; end=pass", 200, 1), ("head=go; end=block", 403, 2))):
        got = setup.nginx.request(f"/step/{i}/", peer)[0]
        check(got == status, peer, "gives", got)
        session, = setup.peer.finished(f"/step/{i}/")
        check(done(session) == (ENDED, verdict, status), peer, "gives", session)
        if status == 200:
            until(10, "the server has the request", lambda: behind_saw(f"/step/{i}/"))
        check(behind_saw(f"/step/{i}/") == (status == 200), "the server behind")
    setup.finish_with(passed=3, blocked=3)

def the_agent_is_not_there():
    two = dict(location=RUST + "waf_agent_down pass;", more=f"location /block/ {{ {RUST} waf_agent_down block; {BEHIND} }}")
    expected = {"/pass/": 200, "/block/": 503}

    def ask(nginx, count=1):
        for path, status in expected.items():
            for answer in together(nginx.request, [(f"{path}{i}", "end=none; head=none") for i in range(count)], threads=count):
                check(answer[0] == status and (status == 200 or answer[2] == b""), path, "gives", answer)

    setup = Setup(configuration(**two), mode=None)
    seconds, _ = timed(ask, setup.nginx)
    check(seconds < 2, "no connection took", seconds)
    setup.peer = Peer(setup.folder)
    until(10, "nginx connects", lambda: setup.peer.began())
    until(10, "the peer decides", lambda: setup.nginx.request("/x", "head=block")[0] == 403)
    counters = setup.finish()
    check(counters["down_connect"] >= 2, "the counters are", counters)
    setup.remove()

    # The peer ends the connection after the head of each request
    setup = Setup(configuration(**two), mode="close=4")
    ask(setup.nginx)
    until(10, "the counters come over the next connection", lambda: setup.nginx.request("/x") and
          setup.peer.counters()["down_lost"] >= 2)
    setup.remove()

    # Nothing comes in time, and the peer shows by the next request that it is there
    setup = Setup(configuration(**two, timeout="1s"))
    slow = concurrent.futures.ThreadPoolExecutor(2)
    waiting = [slow.submit(timed, ask, setup.nginx)]
    while not waiting[0].done():
        check(setup.nginx.request("/else", "head=pass")[0] == 200, "another request does not pass")
        time.sleep(0.1)
    seconds, _ = waiting[0].result()
    check(1.8 < seconds < 8, "two times of 1 s took", seconds)
    check(setup.peer.ended() == 0, "the connection has ended")
    session = setup.peer.finished("/block/")[0]
    check(done(session) == (ENDED, 0, 503), "done is", done(session))
    counters = setup.finish()
    check(counters["down_timeout"] == 2 and counters["down_lost"] == 0, "the counters are", counters)
    setup.remove()

    # The peer does not read for 4 s, so the ring is full
    setup = Setup(configuration(**two, timeout="1s", connections=2048), mode="stop=5000")
    ask(setup.nginx, 200)
    until(20, "the peer reads again", lambda: setup.nginx.request("/y", "head=block")[0] == 403)
    counters = setup.finish()
    check(all(session[-1].kind == DONE for session in setup.peer.sessions("")), "a session has no end")
    check(counters["down_full"] > 30 and counters["down_timeout"] > 100 and counters["down_lost"] == 0,
          "the counters are", counters)

def a_silent_agent_costs_the_time_once():
    setup = Setup(configuration(timeout="2s"), mode="silent")
    seconds, answers = timed(together, setup.nginx.request, [(f"/silent/{i}",) for i in range(20)])
    check(all(answer[0] == 200 for answer in answers) and 1.9 < seconds < 3.9, "20 requests took", seconds)
    check(setup.peer.ended() == 1, "there are", setup.peer.ended(), "ends of a connection")
    counters = setup.finish()
    check(counters["down_timeout"] >= 1 and counters["down_timeout"] + counters["down_lost"] == 20, "the counters are", counters)

def other_requests_go_on():
    setup = Setup()
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        slow = pool.submit(setup.nginx.request, "/slow", "head=block; wait=2000")
        until(10, "the slow one waits", lambda: setup.peer.sessions("/slow"))
        for i in range(50):
            check(setup.nginx.request(f"/quick/{i}", "head=block; status=406")[0] == 406, "a quick one")
        check(not slow.done(), "the slow one is over before the others")
        check(slow.result()[0] == 403, "the slow one is", slow.result())
    setup.finish_with(blocked=51)

def too_long_is_refused():
    conf = lambda down: configuration(
        http="large_client_header_buffers 40 128k;", location=RUST + f"waf_agent_down {down};", timeout="1s")
    alone = "/" + "u" * 29999, "/" + "u" * 30000
    for mode in ("answer", None):
        for down in ("pass", "block"):
            setup = Setup(conf(down), mode)
            passes = 200 if mode or down == "pass" else 503
            for path, headers, status in (
                    (alone[0], [], passes), (alone[1], [], 414), ("/x?" + "u" * 60000, [], 414),
                    (alone[0], ["Host: " + ".".join(["h" * 60] * 45)], 414),
                    ("/name", ["X-Long: " + "v" * 59994], passes), ("/name", ["X-Long: " + "v" * 59995], 431),
                    ("/sum", [f"X-Long{i}: " + "v" * 58000 for i in range(33)], 431)):
                if headers and headers[0].startswith("Host"):
                    with setup.nginx.connect() as s:
                        s.sendall("\r\n".join([f"GET {path} HTTP/1.1", *headers, "Connection: close", "", ""]).encode())
                        answer = read_answer(s)
                else:
                    answer = setup.nginx.request(path, headers=headers)
                check(answer[0] == status, mode, down, path[:9], len(path), [len(h) for h in headers][:2], "gives", answer[0])
                check(status == 200 or answer[2] == b"", "there is content", answer[2][:100])
            if mode:
                check(len(setup.peer.sessions("")) == 2, "the peer has", len(setup.peer.sessions("")), "sessions")
                setup.finish_with(passed=2, refused_length=5)
            setup.remove()

def satisfy_any_does_not_skip_the_check():
    login = 'auth_basic "x"; auth_basic_user_file /run/oas/users;'
    setup = Setup(configuration(more=f"""
        location /allowed/ {{ {RUST} satisfy any; allow all; {login} {BEHIND} }}
        location /denied/ {{ {RUST} satisfy any; deny all; {login} {BEHIND} }}
        location /all/ {{ {RUST} allow all; {login} {BEHIND} }}"""))
    with open(os.path.join(setup.folder, "users"), "w") as file:
        file.write("user:{PLAIN}word\n")
    os.chmod(file.name, 0o644)
    right = ["Authorization: Basic dXNlcjp3b3Jk"]
    for path, peer, headers, status in (
            ("/allowed/1", "head=block; status=406", [], 406), ("/allowed/2", "head=pass", [], 200),
            ("/denied/1", "head=block; status=406", right, 406), ("/denied/2", "head=pass", [], 401),
            ("/denied/3", "head=pass", right, 200), ("/denied/4", "head=block", [], 403),
            ("/all/1", "head=block; status=406", right, 406), ("/all/2", "head=pass", [], 401), ("/all/3", "head=pass", right, 200)):
        got = setup.nginx.request(path, peer, headers=headers)[0]
        check(got == status, path, "gives", got)
        check(done(setup.peer.finished(path)[0])[2] == status, "done of", path)
    setup.finish_with(passed=5, blocked=4)

def error_page_does_not_replace_the_answer():
    pages = "error_page 403 406 414 431 503 @other; error_page 404 = @other;"
    setup = Setup(configuration(
        http="large_client_header_buffers 4 128k;", server=pages, location=RUST + "waf_agent_down block;", timeout="1s",
        more='location @other { return 200 "other"; }'))
    for status in (403, 406, 503):
        answer = setup.nginx.request(f"/{status}", f"head=block; form=1; text=mine; status={status}")
        check(answer[0] == status and b"<p>mine</p>" in answer[2], "the answer is", answer)
    check(setup.nginx.request("/" + "u" * 40000)[0] == 414, "414 is replaced")
    answer = setup.nginx.request("/down", "head=none; end=none")
    check(answer[0] == 503 and answer[2] == b"", "the answer is", answer)
    setup.finish()

def an_answer_is_not_stored():
    added = """expires 30d; add_header X-Own mine always; add_header Cache-Control public always;
        add_header ETag '"v1"' always; add_header Last-Modified "Mon, 28 Sep 1970 06:00:00 GMT" always;"""
    setup = Setup(configuration(server=added, location=RUST + "waf_agent_down block;", timeout="1s"))

    def own_of(headers):
        return {name: value for name, value in headers if name in ("expires", "etag", "last-modified", "x-own")}

    cases = (("form=2; status=307; location=/x", 307), ("form=1", 403), ("form=1; status=200", 200), ("status=200", 200),
             ("status=403", 403), ("head=none; end=none", 503))
    for protocol in PROTOCOLS:
        for i, (peer, expected) in enumerate(cases):
            status, headers, content = setup.nginx.curl(
                protocol, f"/stored/{i}", peer if "head" in peer else "head=block; " + peer)
            stored = value_of(headers, "cache-control")
            check(status == expected and stored == "no-store" and own_of(headers) == {"x-own": "mine"},
                  protocol, peer, "gives", status, headers)
            check(("</html>" in content.decode()) == ("form=1" in peer), "the content is", content)
    # What passes keeps the headers of its location
    status, headers, _ = setup.nginx.request("/passes", "head=pass")
    check(status == 200 and sorted(value for name, value in headers if name == "cache-control") == ["max-age=2592000", "public"]
          and len(own_of(headers)) == 4, "what passes has", status, headers)
    setup.finish()

def a_further_pass_is_a_session():
    setup = Setup(configuration(more=f"""
        location /twice/ {{ {RUST} try_files /none @again; }}
        location @again {{ {RUST} rewrite ^ /again/$uri break; {BEHIND} }}
        location /away/ {{ {RUST} try_files /none @cpp; }}
        location @cpp {{ cp-nano-nginx-attachment off; {BEHIND} }}
        location /here/ {{ cp-nano-nginx-attachment off; try_files /none @again; }}
        location /failed/ {{ {RUST} proxy_pass http://127.0.0.1:1; error_page 502 = @again; }}
        location /late/ {{ cp-nano-nginx-attachment off; proxy_pass http://127.0.0.1:1; error_page 502 = @again; }}"""))
    check(setup.nginx.request("/twice/1", "head=pass")[0] == 200, "it does not pass")
    first, second = setup.peer.finished("/twice/1", 2)
    check([s[0].fields["flags"] for s in (first, second)] == ["0", "1"], "the starts are", first[0], second[0])
    check(done(first) == (ENDED, 1, 0) and done(second) == (ENDED | FURTHER, 1, 200), done(first), done(second))
    messages = setup.peer.messages()
    check(messages.index(first[-1]) < messages.index(second[0]), "the first session ends after the second one begins")
    check(setup.nginx.request("/twice/2", "head=block")[0] == 403, "it is not blocked")
    check(len(setup.peer.finished("/twice/2")) == 1, "it has more than one session")
    check(setup.nginx.request("/away/", "head=pass")[0] == 200, "it does not pass")
    check(done(setup.peer.finished("/away/")[0]) == (ENDED, 1, 0), "the session does not end before the other engine")
    check(setup.nginx.request("/here/", "head=block")[0] == 403, "a location behind another engine is not examined")
    # The first pass has looked for a body, and there was none
    status = setup.nginx.request("/failed/", "head=go; end=pass")[0]
    sessions = setup.peer.finished("/failed/", 2)
    check(status == 200 and [s[0].fields["flags"] for s in sessions] == ["0", "1"], "the status is", status, sessions)
    with setup.nginx.connect() as s:
        for i in range(2):
            check(ask_again(s, "/late/", "head=block")[0] == 403, "it is not blocked")
    setup.finish_with(passed=5, blocked=4)

def a_pass_after_the_answer_ends():
    setup = Setup(configuration(more=f"""
        location /then/ {{ {RUST} {BEHIND} post_action @then; }}
        location /gif {{ {RUST} empty_gif; post_action @gif; }}
        location @gif {{ {RUST} empty_gif; }}
        location @then {{ {RUST} rewrite ^ /after/$uri break; {BEHIND} }}"""))
    for peer, status in (("head=pass", 200), ("head=block", 403)):
        with setup.nginx.connect(5) as s:
            for i in range(2):
                check(ask_again(s, f"/then/{status}/{i}", peer)[0] == status, "the status of", peer, i)
            setup.peer.finished(f"/then/{status}/", 4)
    check(behind_saw("/after//then/200/0"), "the second pass is not at the server")
    # As without the module, it does not need the client any more
    with setup.nginx.connect(5) as s:
        check(ask_again(s, "/then/left", "head=pass; wait=500")[0] == 200, "the status before the client leaves")
    setup.peer.finished("/then/left", 2)
    until(5, "the server has the pass after a client that left", lambda: behind_saw("/after//then/left"))
    # The first pass has dropped the body
    with setup.nginx.connect(5) as s:
        s.sendall(b"GET /gif/1 HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: head=pass\r\nTransfer-Encoding: chunked\r\n\r\n"
                  b"1\r\nx\r\n0\r\n\r\n")
        check(read_answer(s)[0] == 200, "the status of a request with a body")
    check(setup.nginx.curl("2", "/gif/2", "head=pass", "-X", "GET", "-d", "x")[0] == 200, "the status with HTTP/2")
    for i in range(1, 3):
        sessions = setup.peer.finished(f"/gif/{i}", 2)
        check([s[0].fields["flags"] for s in sessions] == ["2", "1"], "the flags are", sessions)
    setup.finish_with(passed=10, blocked=4)

def new_requests_wait_for_the_greeting():
    setup = Setup(mode="slow-greeting")
    answers = together(setup.nginx.request, [(f"/new/{i}", f"head=block; status={410 + i}") for i in range(10)])
    check([answer[0] for answer in answers] == [410 + i for i in range(10)], "the statuses are", [a[0] for a in answers])
    setup.finish_with(blocked=10)
    setup.remove()
    # Not longer than the time of a step
    setup = Setup(configuration(timeout="500ms"), mode="slow-greeting")
    answers = together(setup.nginx.request, [(f"/new/{i}", "head=block") for i in range(10)])
    check([answer[0] for answer in answers] == [200] * 10, "the statuses are", [a[0] for a in answers])
    setup.remove()
    # Both parts can be there before the worker reads the first one
    for _ in range(5):
        setup = Setup(configuration(workers=2), mode="two-parts")
        check(setup.nginx.request("/x", "head=block")[0] == 403, "it is not blocked")
        time.sleep(3.5)
        check(len(setup.peer.began()) == 2, "there are", len(setup.peer.began()), "connections")
        setup.remove()

def a_reload_keeps_the_waiting_requests():
    setup = Setup(mode="slow-greeting")
    nginx = setup.nginx
    check(nginx.request("/first", "head=block")[0] == 403, "the first one is not blocked")
    waiting = [(f"/before/{i}", f"wait=2500; head={'block' if i % 2 else 'pass'}; form=1; status={410 + i}") for i in range(20)]
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        before = pool.submit(together, nginx.request, waiting)
        until(10, "all of them wait", lambda: len(setup.peer.sessions("/before/")) == 20)
        nginx.signal("HUP")
        until(10, "the new worker begins", lambda: len(setup.peer.began()) == 2 or "gracefully" in nginx.read())
        after = together(nginx.request, [(f"/after/{i}", "head=block") for i in range(10)])
        check(all(answer[0] == 403 for answer in after), "the new ones are", [answer[0] for answer in after])
        before = before.result()
    ids = {s[0].fields["uri"]: next(m.fields["id"] for m in s if m.kind == VERDICT) for s in setup.peer.sessions("/before/")}
    for i, (status, headers, content) in enumerate(before):
        check(status == (410 + i if i % 2 else 200), "request", i, "gets", status)
        check(not i % 2 or value_of(headers, "x-event-id") == ids[f"/before/{i}"] and ids[f"/before/{i}"].encode() in content,
              "request", i, "has the id of another one")
    until(10, "the old worker ends", lambda: len(nginx.workers()) == 1)
    check(len(set(setup.peer.began().values())) == 2, "there are more than two workers")
    setup.finish_with(passed=10, blocked=21)

def a_reload_keeps_the_bodies_that_wait_for_room():
    setup = Setup(bodies())
    nginx, body = setup.nginx, Body(size=1 << 20)
    asked = [("1", f"/{mode}/before/{mode}/{i}", GO + "room=20000; room-after=2500; tell=300", body) for mode in ("on", "off") for i in range(5)]
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        before = pool.submit(together, nginx.upload, asked)
        until(10, "all of them wait", lambda: len(setup.peer.sessions("/before/")) == 10)
        time.sleep(0.5)
        nginx.signal("HUP")
        before = before.result()
    check([answer[0] for answer in before] == [200] * 10, "the statuses are", [answer[0] for answer in before])
    until(10, "the old worker ends", lambda: len(nginx.workers()) == 1)
    setup.finish_with(passed=10)

def an_old_worker_gives_its_place_back():
    setup = Setup(configuration(more=f"""location /upgrade/ {{ {RUST} {BEHIND} proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade; }}"""))
    nginx = setup.nginx
    with nginx.connect() as s:
        s.sendall(b"GET /upgrade/1 HTTP/1.1\r\nHost: a.example.com\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n")
        data = b""
        while b"\r\n\r\n" not in data:
            data += s.recv(65536)
        check(data.startswith(b"HTTP/1.1 101"), "the answer is", data)

        def echo(text):
            s.sendall(text)
            got = b""
            while len(got) < len(text):
                got += s.recv(100)
            check(got == text, "the echo is", got)
        echo(b"before")
        check(setup.peer.ended() == 0 and len(nginx.workers()) == 1, "it begins with one worker")
        nginx.signal("HUP")
        until(10, "the old connection ends", lambda: setup.peer.ended() == 1)
        echo(b"after")
        until(10, "the new worker decides", lambda: nginx.request("/x", "head=block")[0] == 403)
        echo(b"later")
        check(setup.peer.ended() == 1, "there are more ends")
    setup.finish()

def the_end_of_a_worker_waits_for_the_registration_thread():
    setup = Setup(options=["-v", f"{DIR}/late.so:/late.so:ro", "-e", "LD_PRELOAD=/late.so"])
    setup.finish()
    events = re.findall(r"late: (.*)", setup.nginx.read())
    check(events == ["the thread goes on", "a module is unloaded"], "the events are", events)

def a_client_that_leaves_frees_everything():
    setup = Setup()
    for protocol in PROTOCOLS:
        for kind, options in (("get", ()), ("post", ("-H", "Content-Length: 1000", "-d", "a"))):
            path = f"/leaves/{protocol}/{kind}"
            # curl sends nothing when it ends a connection of HTTP/3, but it does when it ends one of two requests
            beside = (f"/stays/{kind}", "wait=2000; head=pass") if protocol == "3" else None
            setup.nginx.curl(protocol, path, "head=block; wait=2500", *options, seconds=1, beside=beside)
            session, = setup.peer.finished(path)
            check(done(session) == (ENDED if kind == "get" else 0, 0, 499), protocol, kind, "done is", done(session))
            check(VERDICT not in kinds(session), "the verdict came before the end")
    time.sleep(2)
    check(setup.nginx.request("/x", "head=block; bad=unknown-session")[0] == 403, "the next one is not blocked")
    check(setup.peer.ended() == 0, "the connection has ended")
    setup.finish_with(blocked=1, aborted=2 * len(PROTOCOLS), passed=2 * ("3" in PROTOCOLS))

def a_client_can_close_its_sending_side():
    # nginx sends a file in any case. To a POST for a file it says 405.
    kinds = {"ignore": (BEHIND + " proxy_ignore_client_abort on;", 200), "file": ("alias /etc/nginx/nginx.conf;", 405)}
    engines = {"with": RUST, "without": "cp-nano-nginx-attachment off;"}
    setup = Setup(configuration(more="".join(f"location /{engine}/{kind} {{ {first} {content} }}\n"
                                             for engine, first in engines.items() for kind, (content, _) in kinds.items())))
    count = 0
    for engine in engines:
        for kind, (_, status) in kinds.items():
            for size in 0, 100, 100000:
                for peer in "head=go", "head=go; wait=200":
                    with setup.nginx.connect(10) as s:
                        head = [f"{'POST' if size else 'GET'} /{engine}/{kind} HTTP/1.1", "Host: a.example.com", f"X-Peer: {peer}",
                                f"Content-Length: {size}", "", ""]
                        s.sendall("\r\n".join(head).encode() + bytes(size))
                        s.shutdown(socket.SHUT_WR)
                        got = read_answer(s)[0]
                    check(got == (status if size else 200), engine, kind, size, peer, "gives", got)
                    count += engine == "with"
    setup.finish_with(passed=count)

def an_answer_that_is_not_valid_ends_the_connection():
    names = ("short", "kind", "twice", "cleared-first", "cleared-too-much", "position", "room-back", "cleared-back")
    setup = Setup(configuration(location=RUST + "waf_agent_down block;"))
    for i, name in enumerate(names):
        seconds, answer = timed(setup.nginx.request, f"/bad/{name}", f"bad={name}; head=go; end=pass; later=2000",
                                method="POST" if name == "cleared-back" else "GET", body=b"abc" if name == "cleared-back" else b"")
        check(answer[0] == 503 and seconds < 2.5, name, "gives", answer[0], "after", seconds)
        until(5, "the connection ends", lambda: setup.peer.ended() == i + 1)
        until(5, "it connects again", lambda: setup.nginx.request("/x", "head=block")[0] == 403)
    counters = setup.finish()
    check(counters["down_lost"] == len(names), "the counters are", counters)
    setup.remove()
    # A greeting that is not valid
    setup = Setup(configuration(timeout="1s"), mode="one-descriptor")
    check(setup.nginx.request("/x", "head=block")[0] == 200, "it does not pass")
    until(10, "it tries again", lambda: len(setup.peer.began()) >= 4)
    setup.remove()
    setup = Setup(configuration(timeout="1s"), mode="more-descriptors")
    until(20, "it tries again", lambda: len(setup.peer.began()) >= 8)
    links = [link for link in descriptors(setup.nginx) if "memfd" in link]
    check(len(links) <= 2, "the worker keeps", links)

def many_verdicts_at_once():
    setup = Setup(configuration(connections=2048, timeout="10s"))
    count = 300
    answers = together(setup.nginx.request, [
        (f"/many/{i}/", f"head=block; gather={count}; status={400 + i % 100}") for i in range(count)], threads=count)
    check([answer[0] for answer in answers] == [400 + i % 100 for i in range(count)], "a verdict is missing or at the wrong place")
    setup.finish_with(blocked=count)

def a_chatty_agent_leaves_time_for_others():
    setup = Setup(mode="chatty=6000")
    for i in range(20):
        for path, peer, status in (("/ready", None, 200), (f"/chatty/{i}", "head=block", 403)):
            check(setup.nginx.request(path, peer)[0] == status, path, "has another status")
    check("the pause begins" not in setup.peer.read(), "the requests had to wait")
    until(10, "it is silent", lambda: setup.peer.read().count("the pause begins") == 3)
    setup.finish_with(blocked=20)

def an_old_agent_is_logged_once():
    setup = Setup(mode="old")
    time.sleep(3)
    check(setup.nginx.request("/x", "head=block")[0] == 200, "it does not pass")
    lines = [line for line in setup.nginx.read().split("\n") if "oas-agent" in line]
    check(len(setup.peer.began()) >= 4 and len(lines) == 1 and "version" in lines[0], "the lines are", lines)
    setup.remove()
    setup = Setup(mode="later")
    check(setup.nginx.request("/x", "head=block")[0] == 200, "it does not pass")
    until(10, "the peer decides", lambda: setup.nginx.request("/x", "head=block")[0] == 403)
    lines = [line for line in setup.nginx.read().split("\n") if "oas-agent" in line]
    check(len(lines) == 1 and "stands" in lines[0], "the lines are", lines)

def an_older_agent_gets_the_whole_body():
    setup = Setup(bodies(), mode="older")
    body = Body(size=1 << 20)
    answers = together(setup.nginx.upload, [("1", f"/{mode}/older/{mode}/{i}", GO, body) for mode in ("on", "off") for i in range(4)])
    check([a[0] for a in answers] == [200] * 8, "the statuses are", [a[0] for a in answers])
    for session in setup.peer.finished("/older/", 8):
        check(body_of(session) == (body.length, body.crc()), "at the peer", body_of(session))
    # Each worker has asked with the new greeting, and at once with the two older ones
    check(len(setup.peer.began()) == 3, "the greetings are", len(setup.peer.began()))
    setup.finish_with(passed=8)

def rust_sites_need_no_cpp_agent():
    # The second socket of the peer is the one where the C++ agent takes registrations
    folder = os.path.join(DIR, f"case{Setup.count + 1}")
    setup = Setup(configuration(more=f"location /cpp/ {{ {BEHIND} }}"), other="cp-nano-attachment-registration",
                  options=["-v", f"{folder}:/dev/shm/check-point"])
    for i in range(20):
        check(setup.nginx.request(f"/rust/{i}", "head=block")[0] == 403, "a request is not blocked")
        check(setup.nginx.request(f"/rust/{i}", "head=pass")[0] == 200, "a request does not pass")
    check("other socket" not in setup.peer.read(), "nginx has tried to register")
    setup.nginx.request("/cpp/")
    until(10, "a request for the C++ agent registers", lambda: "other socket" in setup.peer.read())
    check(not setup.peer.sessions("/cpp/"), "the peer has a request of the C++ agent")
    setup.finish_with(blocked=20, passed=20)

def threads(nginx, worker):
    return int(re.search(r"^Threads:\s+(\d+)$", docker("exec", nginx.name, "cat", f"/proc/{worker}/status").stdout, re.M)[1])

def every_location_is_rust(**options):
    """The directive is in the locations, and the server has none"""
    return configuration(**options).replace("access_log off;", "access_log off; waf_engine rust;")

def the_old_engine_starts_only_if_a_location_uses_it():
    every, cpp = dict(http="waf_engine rust;", location=""), "waf_engine cpp;"
    by_location = every_location_is_rust().rstrip()[:-1]
    # Each configuration comes by a reload after the one before
    rows = [
        (configuration(**every), False),
        (configuration(**every, more=f"location /cpp/ {{ {cpp} }}"), True),
        (configuration(**every, more=f"location /off/ {{ {OFF} }} location /both/ {{ {cpp} {OFF} }}"), False),
        (configuration(**every, more=f"location /a/ {{ location /a/b/ {{ {cpp} }} }}"), True),
        # Only locations count, and not a server for names that no site has
        (by_location + "server { listen 81; return 404; } }", False),
        # An "if" is no location, although nginx keeps it like one
        (by_location + "server { listen 81; if ($host = b.example.com) { return 301 http://a.example.com/; } return 404; } }", False),
        (by_location + "server { listen 81; location /b/ {} } }", True),
        (configuration(http=OFF, location=""), False),
        (configuration(location=""), True),
    ]
    # The second socket of the peer is the one where the C++ agent takes registrations
    folder = os.path.join(DIR, f"case{Setup.count + 1}")
    setup = Setup(rows[0][0], other="cp-nano-attachment-registration", options=["-v", f"{folder}:/dev/shm/check-point"])
    nginx, workers = setup.nginx, []
    for number, (conf, starts) in enumerate(rows):
        if number:
            with open(os.path.join(folder, "nginx.conf"), "w") as file:
                file.write(conf)
            nginx.signal("HUP")
        until(20, "only the new worker is there", lambda: len(nginx.workers()) == 1 and nginx.workers()[0] not in workers)
        workers += nginx.workers()
        until(10, "it answers", nginx.answers)
        time.sleep(0.3)
        count = threads(nginx, workers[-1])
        check(count == (2 if starts else 1), "with configuration", number, "there are", count, "threads")
    until(10, "it registers", lambda: "other socket" in setup.peer.read())
    setup.finish()
    # Not even a line in the log, from its start to its end
    lines = [len(re.findall(rf"@ngx_.* pid {worker}\]", nginx.read())) for worker in workers]
    check([count > 0 for count in lines] == [starts for _, starts in rows], "the lines are", lines)

def a_request_to_a_server_itself_starts_the_old_engine():
    # None of the locations takes the address of the last request, so the engine of the server counts
    folder = os.path.join(DIR, f"case{Setup.count + 1}")
    conf = every_location_is_rust(server="root /usr/share/nginx/html;").replace("location / ", "location /x/ ")
    setup = Setup(conf, other="cp-nano-attachment-registration", options=["-v", f"{folder}:/dev/shm/check-point"])
    check(setup.nginx.request("/x/1", "head=block")[0] == 403, "the request is not blocked")
    check("@ngx_" not in setup.nginx.read() and "other socket" not in setup.peer.read(), "the old engine has started")
    for i in range(2):
        check(setup.nginx.request("/index.html")[0] == 200, "the page of the server does not come")
    until(10, "it registers", lambda: "other socket" in setup.peer.read())
    setup.finish_with(blocked=1)
    check(setup.nginx.read().count("Timer successfully added") == 1, "the keep alive signal starts more or less than once")
    check(setup.nginx.read().count("Timer successfully deleted") == 1, "the keep alive signal does not end")

def descriptors(nginx):
    """What the only worker has open"""
    worker, = nginx.workers()
    return docker("exec", "--privileged", nginx.name, "sh", "-c",
                  f"for f in /proc/{worker}/fd/*; do readlink $f; done").stdout.split("\n")

def without_the_engine_nothing_is_opened():
    found = []
    for http in ("", "waf_agent_down block;"):
        conf = configuration(http=http, location="")
        if not http:
            conf = conf.replace("waf_agent_socket /run/oas/socket; waf_agent_timeout 3s;", "")
        setup = Setup(conf)
        check(setup.nginx.request("/x")[0] == 200, "it does not pass")
        time.sleep(1)
        links = descriptors(setup.nginx)
        found.append(sorted(re.sub(r"\d+", "N", link) for link in links if not link.startswith("/asan/")))
        check(not setup.peer.began(), "there is a connection to the peer")
        setup.remove()
    check(found[0] == found[1], "the descriptors are", found)

def the_numbers_add_up():
    setup = Setup(configuration(workers=3, timeout="2s"))
    kind = ("head=block", "head=pass", "head=go; end=block", "head=go; end=pass", "head=block; wait=300")
    answers = together(setup.nginx.request, [(f"/n/{i}", kind[i % 5]) for i in range(500)])
    check([a[0] for a in answers] == [(403, 200, 403, 200, 403)[i % 5] for i in range(500)], "a status is wrong")
    until(8, "the counters come by themselves", lambda: setup.peer.counters()["sessions"] == 500)
    check(len(setup.peer.finished("/n/", 500)) == 500, "sessions")
    setup.finish_with(blocked=300, passed=200)

# Two locations: /on/ collects a body before it goes on, /off/ does not. The server behind gets the rest of the path.
MODES = "".join(f"location /{name}/ {{ {RUST} proxy_request_buffering {name}; proxy_pass http://behind:8080/; }}\n"
                for name in ("on", "off"))
GO = "head=go; "

def bodies(more="", **options):
    return configuration(more=MODES + more, **options)

def a_body_waits_for_its_verdict():
    setup = Setup(bodies())
    nginx, peer = setup.nginx, setup.peer
    passed = blocked = 0
    for size in 0, 3, 1024, 1025, 100000, 300000:
        for mode in "on", "off":
            body = Body(size=size)
            for with_length in (True, False):
                if with_length and size == 0:
                    continue
                name = f"/waits/{size}/{mode}/{int(with_length)}"
                answers = [nginx.upload("1", f"/{mode}{name}/{end}", GO + f"end={end}", body, with_length=with_length)[0]
                           for end in ("pass", "block")]
                check(answers == [200, 403], name, "gives", answers)
                check(behind_got(name + "/pass") == [(size, 1, body.crc())], name, "at the server", behind_got(name + "/pass"))
                for session in peer.finished(name, 2):
                    check(body_of(session) == (size, body.crc()), name, "at the peer", body_of(session))
                    check(session[0].fields["flags"] == "2" and done(session)[0] == ENDED, session[0], done(session))
                    check(all(int(m.fields["length"]) <= 32760 for m in session if m.kind == BODY), "a piece is too long")
                if mode == "on":
                    check(not behind_saw(name + "/block"), "the server got a blocked request")
                elif behind_saw(name + "/block"):
                    check(behind_got(name + "/block")[0][1] == 0, "a blocked request is complete at the server")
                passed, blocked = passed + 1, blocked + 1
    setup.finish_with(passed=passed, blocked=blocked)

def a_body_waits_for_room():
    setup = Setup(bodies(timeout="1s"))
    nginx, peer = setup.nginx, setup.peer
    body = Body(size=1 << 20)
    asked = []
    for mode in "on", "off":
        # Longer than the time of a step, because the peer says again and again that they wait
        asked += [("1", f"/{mode}/room/{mode}/{i}", GO + f"room={first}; room-after=2500; tell=300", body)
                  for i, first in enumerate((0, 20000, 100000))]
        # The whole body is there, and the peer says that its request waits
        asked.append(("1", f"/{mode}/end/{mode}", GO + "later=2500; tell=300", body))
        asked.append(("1", f"/{mode}/late/{mode}", GO + "later=2500", body))
    if "2" in PROTOCOLS:
        asked.append(("2", "/off/room/off/3", GO + "room=20000; room-after=2500; tell=300", body))
    before = time.monotonic()
    answers = together(nginx.upload, asked)
    check(time.monotonic() - before > 2.4, "they did not wait")
    check([a[0] for a in answers] == [200] * len(asked), "the statuses are", [a[0] for a in answers])
    for path in {path for _, path, _, _ in asked}:
        path = path.split("/", 2)[2]
        check(behind_got("/" + path) == [(body.length, 1, body.crc())], path, "at the server", behind_got("/" + path))
    for mode in "on", "off":
        for i, first in enumerate((4096, 20000, 100000)):
            session, = peer.finished(f"/room/{mode}/{i}")
            came = 0
            for m in session:
                if m.kind == VERDICT and m.fields.get("room") == str(2 ** 64 - 1):
                    break
                if m.kind == BODY:
                    came += int(m.fields["length"])
            check(came == first, "without more room came", came, "and not", first)
            check(body_of(session) == (body.length, body.crc()), "at the peer", body_of(session))
    # Only those are late whose requests do not wait
    setup.finish_with(passed=len(asked) - 2, down_timeout=2)

def the_end_of_a_stream_can_come_on_its_own():
    setup = Setup(bodies())
    count = 0
    for protocol in set(PROTOCOLS) & {"2", "3"}:
        for block in False, True:
            body = Body(b"a" * 3000, end=b"wrong" if block else b"right", pause_at_end=1)
            paths = [f"/alone/{protocol}/{int(block)}/{i}" for i in range(10)]
            answers = together(setup.nginx.upload, [(protocol, "/off" + path, GO + "find=wrong", body) for path in paths], threads=5)
            check([a[0] for a in answers] == [403 if block else 200] * 10, protocol, "the statuses are", [a[0] for a in answers])
            count += 10
            for path in paths:
                session, = setup.peer.finished(path)
                last = max(m.at for m in session if m.kind == BODY)
                if block:
                    check(not behind_saw(path) or behind_got(path)[0][1] == 0, "a blocked request is complete at the server")
                    continue
                end, = (m.at for m in session if m.kind == END)
                check(end - last > 700, "curl ends the stream", end - last, "ms after the last byte, so this shows nothing")
                check(behind_got(path) == [(body.length, 1, body.crc())], "the server got", behind_got(path))
                complete = int(re.search(rf"(\d+) end {path} ", behind.read("out"))[1])
                check(complete >= next(m.at for m in session if m.kind == VERDICT and m.fields["step"] == "2"),
                      "the request is complete before its verdict")
    setup.finish_with(**({"passed": count // 2, "blocked": count // 2} if count else {}))

def a_small_body_without_a_length_is_examined():
    setup = Setup(bodies())
    count = 0
    for protocol in set(PROTOCOLS) & {"2", "3"}:
        for mode in "on", "off":
            for text, status in ("right", 200), ("wrong", 403):
                path = f"/{mode}/small/{protocol}/{mode}/{text}"
                got = setup.nginx.curl(protocol, path, GO + "find=wrong", "-H", "Content-Length:", "-d", text)[0]
                session, = setup.peer.finished(path)
                names = [name.lower() for m in session if m.kind == HEADERS for name, _ in m.headers]
                check("content-length" not in names and session[0].fields["flags"] == "2", path, "begins with", session[:2])
                check(got == status and body_of(session)[0] == 5, path, "gives", got, "and the peer got", body_of(session))
                count += 1
                if protocol == "2":
                    # The end is a mark of the only frame, and everything comes in one piece
                    path += "/frame"
                    with setup.nginx.connect(10) as s:
                        begin_stream(s, path, GO + "find=wrong", text.encode(), True)
                        got = read_stream(s, True)[0]
                    session, = setup.peer.finished(path)
                    check(got == status and body_of(session)[0] == 5, path, "gives", got, "and the peer got", body_of(session))
                    count += 1
    setup.finish_with(**({"passed": count // 2, "blocked": count // 2} if count else {}))

def a_field_after_a_file_is_examined():
    setup = Setup(bodies())
    for protocol in PROTOCOLS:
        for mode in "on", "off":
            path = f"/{mode}/field/{protocol}{mode}"
            status = setup.nginx.upload(protocol, path, GO + "find=wrong", multipart(20 << 20, "wrong"), headers=FORM)[0]
            check(status == 403, path, "gives", status)
            session, = setup.peer.finished(path)
            check(done(session)[1:] == (2, 403), "done is", done(session))
            behind_path = path[len(mode) + 1:]
            check(not behind_saw(behind_path) or mode == "off" and behind_got(behind_path)[0][1] == 0, "the server got it")
    setup.finish_with(blocked=2 * len(PROTOCOLS))

def parts_at_server(path):
    return [int(n) for n in re.findall(rf" part {re.escape(path)} bytes=(\d+)$", behind.read("out"), re.M)]

def only_cleared_bytes_go_on():
    setup = Setup(bodies())
    body = Body(size=200000)
    for with_length, last in ((True, 200000 - 1024), (False, 200000)):
        path = f"/steps/{int(with_length)}"
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            answer = pool.submit(setup.nginx.upload, "1", "/off" + path, GO + "clear=70001; more=1500; later=2500", body,
                                 with_length=with_length)
            until(10, "the cleared bytes are at the server", lambda: 70001 in parts_at_server(path))
            time.sleep(0.7)
            check(max(parts_at_server(path)) == 70001, "the server has", max(parts_at_server(path)))
            until(10, "everything that is cleared is there", lambda: max(parts_at_server(path)) >= last)
            time.sleep(0.3)
            check(max(parts_at_server(path)) == last and not answer.done(), "the server has", max(parts_at_server(path)))
            check(answer.result()[0] == 200 and behind_got(path) == [(200000, 1, body.crc())], "the end is", answer.result())
    # Many bytes that are not cleared do not stop the reading, and an agent that does not clear them costs its time
    path = "/steps/much"
    body = Body(size=10 << 20)
    status = setup.nginx.upload("1", "/off" + path, GO + "clear=1", body)[0]
    check(status == 200 and behind_got(path) == [(body.length, 1, body.crc())], "the status is", status)
    setup.finish_with(passed=3)
    setup.remove()
    setup = Setup(bodies(timeout="1s"))
    body = Body(size=40 << 20)
    status = setup.nginx.upload("1", "/off/steps/limit", GO + "clear=1", body)[0]
    session, = setup.peer.sessions("/steps/limit")
    check(status == 200 and behind_got("/steps/limit") == [(body.length, 1, body.crc())] and 16 << 20 < body_of(session)[0] < 18 << 20,
          "the status is", status, "and the peer got", body_of(session))
    setup.finish_with(down_timeout=1)

def a_blocked_body_ends_the_connection_to_the_server():
    setup = Setup(bodies())
    for protocol in PROTOCOLS:
        path = f"/steps/blocked/{protocol}"
        body = Body(size=300000, end=b"wrong", pieces=3, pause=0.5)
        status, headers, content = setup.nginx.upload(protocol, "/off" + path, GO + "find=wrong; form=1; status=406", body)
        check(status == 406 and b"</html>" in content and value_of(headers, "x-event-id"), "the answer is", status, content[:100])
        got, = behind_got(path)
        check(100000 <= got[0] < 300005 and got[1] == 0, "the server got", got)
        until(10, "the request is in the log", lambda: setup.nginx.statuses("/off" + path) == [406])
    # The verdict can come before the server is connected, and before the client has sent anything
    status = setup.nginx.upload("1", "/on/early/", GO + "early=block; at=1", Body(b"a", 100000, pieces=100, pause=0.02))[0]
    check(status == 403 and not behind_saw("/early/"), "the status is", status)
    setup.finish_with(blocked=len(PROTOCOLS) + 1)

def a_block_after_the_answer_of_the_server_sends_no_second_header():
    setup = Setup(bodies(more=f"location /both/ {{ {RUST} proxy_request_buffering off; proxy_buffering off; {BEHIND} }}"))
    for text, name in (b"wrong", "blocked"), (b"right", "passed"):
        with setup.nginx.connect(10) as s:
            s.sendall(f"POST /both/{name} HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: {GO}find=wrong\r\nConnection: close\r\nContent-Length: 5005\r\n\r\n".encode()
                      + b"a" * 5000)
            data = b""
            while b"first" not in data:
                part = s.recv(65536)
                check(part, "the connection was closed", data)
                data += part
            s.sendall(text)
            while part := s.recv(65536):
                data += part
        check(data.count(b"HTTP/1.1") == 1 and (b"second" in data) == (name == "passed"), name, "gives", data)
        check(behind_got(f"/both/{name}")[0][1] == int(name == "passed"), "the server got", behind_got(f"/both/{name}"))
    setup.finish_with(blocked=1, passed=1)

def the_next_request_is_read_from_its_start():
    setup = Setup(bodies())
    after = b"GET /next HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: head=block; status=410\r\nConnection: close\r\n\r\n"
    for mode in "on", "off":
        for kind, body in ("chunked", b"5\r\nwrong\r\n0\r\n\r\n"), ("length", b"wrong"):
            field = "Transfer-Encoding: chunked" if kind == "chunked" else "Content-Length: 5"
            for late in False, True:
                for end, status in ("pass", 200), ("block", 403):
                    head = f"POST /{mode}/then/ HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: {GO}end={end}\r\n{field}\r\n\r\n".encode()
                    with setup.nginx.connect(10) as s:
                        if late:
                            s.sendall(head)
                            time.sleep(0.3)
                            s.sendall(body + after)
                        else:
                            s.sendall(head + body + after)
                        data = b""
                        try:
                            while part := s.recv(65536):
                                data += part
                        except ConnectionResetError:
                            pass
                    found = [int(n) for n in re.findall(rb"HTTP/1\.1 (\d+)", data)]
                    # nginx can close the connection after a block, but it never reads the next request from its middle
                    check(found == [status, 410] or end == "block" and found == [403], mode, kind, late, end, "gives", found)
    setup.finish()

def an_early_pass_sends_nothing_more():
    setup = Setup(bodies())
    for protocol in PROTOCOLS:
        for mode in "on", "off":
            for how in "early=pass; at=65536", "head":
                path = f"/early-pass/{protocol}/{mode}/{'head' if how == 'head' else 'bytes'}"
                body = Body(size=20 << 20)
                status = setup.nginx.upload(protocol, f"/{mode}{path}", "head=pass" if how == "head" else GO + how, body,
                                            method="PUT")[0]
                check(status == 200 and behind_got(path) == [(body.length, 1, body.crc())], path, "gives", status, behind_got(path))
                session, = setup.peer.finished(path)
                check(body_of(session)[0] < (6 << 20 if how != "head" else 1) and END not in kinds(session) and
                      done(session) == (0, 1, 200), "the peer got", body_of(session), done(session))
    setup.finish_with(passed=4 * len(PROTOCOLS))

def an_early_answer_of_the_server_passes():
    setup = Setup(bodies())
    for protocol in PROTOCOLS:
        path = f"/early/{100000 + int(protocol)}"
        body = Body(size=1000000, pieces=10, pause=0.1)
        status, headers, content = setup.nginx.upload(protocol, "/off" + path, GO + "clear=500000", body)
        check(status == 503 and value_of(headers, "retry-after") == "7" and content.strip() == b"busy" and
              value_of(headers, "x-event-id") is None, "the answer is", status, headers, content)
        session, = setup.peer.finished(path)
        check(done(session) == (0, 0, 503), "done is", done(session))
        path = f"/after-early/{protocol}"
        check(setup.nginx.upload(protocol, "/off" + path, GO, body)[0] == 200, "the next attempt")
        check(behind_got(path) == [(body.length, 1, body.crc())], "the server got", behind_got(path))
    setup.finish_with(passed=2 * len(PROTOCOLS))

def streams_are_not_held_back():
    setup = Setup(bodies(more=f"""location /upgrade/ {{ {RUST} {BEHIND} proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection upgrade; }}
        location /events/ {{ {RUST} {BEHIND} proxy_buffering off; }}"""))
    with setup.nginx.connect() as s:
        s.sendall(f"POST /events/1 HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: {GO}\r\nContent-Length: 3\r\n\r\nabc".encode())
        data, seen = b"", {}
        while len(seen) < 5:
            part = s.recv(65536)
            check(part, "the stream ended", data)
            data += part
            for i in range(5):
                if f"data: {i}\n\n".encode() in data:
                    seen.setdefault(i, time.monotonic() * 1000)
    def events():
        made = {int(i): int(at) for at, i in re.findall(r"^(\d+) event (\d)$", behind.read("out"), re.M)}
        return made if len(made) == 5 else None
    # The line of the last one can come later than the event itself
    made = until(5, "the server has written its lines", events)
    check(all(seen[i] < made[i + 1] for i in range(4)), "an event comes after the next one is made", seen, made)
    with setup.nginx.connect() as s:
        s.sendall(f"GET /upgrade/2 HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: {GO}\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data:
            data += s.recv(65536)
        for text in b"one", b"two" * 100:
            s.sendall(text)
            got = b""
            while len(got) < len(text):
                got += s.recv(65536)
            check(got == text, "the echo is", got)
    session, = setup.peer.finished("/upgrade/2")
    check(BODY not in kinds(session), "the peer got", kinds(session))
    setup.finish_with(passed=2)

def a_refused_login_reads_no_body():
    login = 'auth_basic "x"; auth_basic_user_file /run/oas/users;'
    setup = Setup(configuration(more=f"""
        location /login/ {{ {RUST} {login} {BEHIND} }}
        location /any/ {{ {RUST} satisfy any; allow all; {login} {BEHIND} }}
        location /static/ {{ {RUST} empty_gif; }}"""))
    with open(os.path.join(setup.folder, "users"), "w") as file:
        file.write("user:{PLAIN}word\n")
    os.chmod(file.name, 0o644)
    right = ["Authorization: Basic dXNlcjp3b3Jk"]
    body = Body(size=100000)
    for path, headers, status, seen, end in (
            ("/login/1", (), 401, 0, "pass"), ("/login/2", right, 200, 100000, "pass"), ("/login/3", right, 403, 100000, "block"),
            ("/any/1", (), 403, 100000, "block"), ("/any/2", (), 200, 100000, "pass")):
        got = setup.nginx.upload("1", path, GO + f"end={end}", body, headers=headers)[0]
        session, = setup.peer.finished(path)
        check(got == status and body_of(session)[0] == seen, path, "gives", got, "and the peer got", body_of(session))
    check("" == docker("exec", setup.nginx.name, "sh", "-c", "find /tmp/bodies -type f").stdout, "there is a file")
    check(setup.nginx.upload("1", "/static/1", GO, body)[0] == 405, "a location that reads no body")
    check(done(setup.peer.finished("/static/1")[0]) == (0, 0, 405), "done is", setup.peer.finished("/static/1")[0][-1])
    setup.finish_with(passed=4, blocked=2)

def a_named_location_gets_the_body_again():
    setup = Setup(configuration(more=f"""
        location /memory/ {{ {RUST} client_body_buffer_size 1m; proxy_pass http://127.0.0.1:1; error_page 502 = @again; }}
        location /file/ {{ {RUST} proxy_pass http://127.0.0.1:1; error_page 502 = @again; }}
        location /only-file/ {{ {RUST} client_body_in_file_only clean; proxy_pass http://127.0.0.1:1; error_page 502 = @again; }}
        location /unread/ {{ {RUST} empty_gif; error_page 405 = @again; }}
        location /dropped/ {{ {RUST} empty_gif; post_action @dropped; }}
        location @dropped {{ {RUST} empty_gif; }}
        location @again {{ {RUST} rewrite ^ /again$uri break; {BEHIND} }}"""))
    count = blocked = 0
    for protocol in PROTOCOLS:
        for name, size in ("memory", 10), ("memory", 300000), ("file", 300000), ("only-file", 10):
            body = Body(size=size, end=b"end")
            path = f"/{name}/{protocol}/{size}"
            status = setup.nginx.upload(protocol, path, GO, body)[0]
            first, second = setup.peer.finished(path, 2)
            check(status == 200 and behind_got("/again" + path) == [(body.length, 1, body.crc())],
                  path, "gives", status, behind_got("/again" + path))
            check([s[0].fields["flags"] for s in (first, second)] == ["2", "3"], "the flags are", first[0], second[0])
            check(body_of(first) == body_of(second) == (body.length, body.crc()), path, body_of(first), body_of(second))
            check(done(first) == (ENDED, 1, 0) and done(second) == (ENDED | FURTHER, 1, 200), done(first), done(second))
            messages = setup.peer.messages()
            check(messages.index(first[-1]) < messages.index(second[0]), "the second session begins before the end of the first")
            count += 2
    # The verdict of the second pass counts too
    status = setup.nginx.upload("1", "/file/blocked", GO + "later=300; early=block; at=400000", Body(size=300000))[0]
    check(status == 200, "the status is", status)
    count += 2
    # A body that the first location has not read comes in the second pass
    for protocol in PROTOCOLS:
        path = f"/unread/{protocol}"
        status = setup.nginx.upload(protocol, path, GO, Body(b"x"))[0]
        first, second = setup.peer.finished(path, 2)
        check(status == 200 and behind_got("/again" + path) == [(1, 1, crc(b"x"))], path, "gives", status)
        check((body_of(first)[0], body_of(second)[0], second[0].fields["flags"]) == (0, 1, "3"), "the sessions are", first, second)
        count += 2
    # A body that nginx has dropped does not come again, and the second pass has none
    for i, (protocol, with_length) in enumerate((p, w) for p in PROTOCOLS if p != "3" for w in (True, False)):
        path = f"/dropped/{i}"
        status = setup.nginx.upload(protocol, path, GO, Body(b"x"), method="GET", with_length=with_length)[0]
        first, second = setup.peer.finished(path, 2)
        check(status == 200 and second[0].fields["flags"] == "1" and END in kinds(second), path, "gives", status, second)
        count += 2
    setup.finish_with(passed=count)

def a_later_part_of_an_earlier_body_does_not_go_on():
    """The first pass ends while the body still comes in, so the second one has only what nginx had until then"""
    setup = Setup(configuration(more=f"""
        location /first/ {{ {RUST} proxy_request_buffering off; proxy_pass http://127.0.0.1:1; error_page 502 = @second; }}
        location @second {{ {RUST} rewrite ^ /second$uri break; {BEHIND} proxy_read_timeout 5s; }}"""))
    for protocol in PROTOCOLS:
        path = f"/first/{protocol}"
        body = Body(size=400000, pieces=5, pause=0.3)
        try:
            # As without the module, the server waits for a body that never comes
            setup.nginx.upload(protocol, path, "head=go; wait=600", body, seconds=3)
        except (Failure, OSError):
            pass
        first, second = setup.peer.finished(path, 2)
        got, = behind_got("/second" + path)
        check(got[1] == 0 and got[0] == body_of(second)[0] < body.length, protocol, "the server got", got, second)
        check(END in kinds(second), "the second session has no end", second)
    if "3" not in PROTOCOLS:
        setup.finish() # nginx waits long for a client of HTTP/3 that has left

def redirects():
    nowhere = "proxy_pass http://127.0.0.1:1;"
    server = "rewrite ^/server/(.*) /new/$1; rewrite ^/server-break/(.*) /new/$1 break; error_page 400 /new/bad;"
    return configuration(server=server, more=f"""
        location /new/ {{ {RUST} {BEHIND} }}
        location /break/ {{ {RUST} rewrite ^ /inside break; {BEHIND} }}
        location /last/ {{ {RUST} rewrite ^/last/(.*) /new/$1 last; }}
        location /plain-last/ {{ rewrite ^/plain-last/(.*) /last/$1 last; }}
        location /try/ {{ {RUST} try_files /none /new/tried?$args; }}
        location /files/ {{ {RUST} alias /etc/nginx/; index nginx.conf; }}
        location /page/ {{ {RUST} {nowhere} error_page 502 = /new/page; }}
        location /accel/ {{ {RUST} proxy_pass http://127.0.0.1/inner/; }}
        location /inner/ {{ {OFF} add_header X-Accel-Redirect /new/accel; return 200; }}
        location /named/ {{ {RUST} try_files /none @named; }}
        location /break-named/ {{ {RUST} rewrite ^ /inside break; {nowhere} error_page 502 = @named; }}
        location /off-break-named/ {{ {OFF} rewrite ^ /inside break; {nowhere} error_page 502 = @named; }}
        location @named {{ {RUST} rewrite ^ /inside break; {BEHIND} }}
        location /many/ {{ {RUST} try_files /none /page/many; }}
        location /away/ {{ {RUST} try_files /none /off/new; }}
        location /off/ {{ {OFF} try_files /none /new$uri; }}
        location /off/named/ {{ {OFF} try_files /none @named; }}
        location /off/last/ {{ {OFF} rewrite ^ /new/last last; }}
        location /refused/ {{ {RUST} proxy_pass http://127.0.0.1/login/; proxy_intercept_errors on; error_page 401 /new/login; }}
        location /login/ {{ {OFF} return 401; }}
        location /leaves/ {{ {RUST} try_files /none /ready; }}""")

def the_path_is_the_one_that_led_to_the_location():
    setup = Setup(redirects())
    # What the client sends, the paths that the peer gets, and the path at the server behind
    for sent, paths, server in (
            ("/x/../old//a%20b?q=1", ["/old/a b"], None), ("/plain/%41", ["/plain/A"], "/plain/%41"),
            ("/break/%41?q=1", ["/break/A"], "/inside?q=1"),
            ("/last/%41?q=1", ["/new/A"], "/new/A?q=1"), ("/plain-last/a", ["/new/a"], "/new/a"),
            ("/server/a", ["/new/a"], "/new/a"), ("/server-break/a", ["/new/a"], "/new/a"),
            ("/try/a?q=1", ["/try/a", "/new/tried"], "/new/tried?q=1"),
            ("/files/", ["/files/", "/files/nginx.conf"], None),
            ("/page/a", ["/page/a", "/new/page"], "/new/page"), ("/accel/a", ["/accel/a", "/new/accel"], "/new/accel"),
            ("/named/a?q=2", ["/named/a", "/named/a"], "/inside?q=2"),
            ("/break-named/a?q=3", ["/break-named/a", "/break-named/a"], "/inside?q=3"),
            ("/off-break-named/a?q=4", ["/off-break-named/a"], "/inside?q=4"),
            ("/many/a?q=5", ["/many/a", "/page/many", "/new/page"], "/new/page"),
            ("/away/a", ["/away/a", "/new/off/new"], "/new/off/new"), ("/off/a", ["/new/off/a"], "/new/off/a"),
            ("/off/named/a?q=6", ["/off/named/a"], "/inside?q=6"), ("/off/last/a", ["/new/last"], "/new/last"),
            ("/leaves/a", ["/leaves/a"], None)):
        check(setup.nginx.request(sent, "head=pass")[0] == 200, sent, "does not pass")
        sessions = setup.peer.finished(sent.replace("%", "%25").replace("=", "%3D"), len(paths))
        # Each start has the paths before it: the one of the client, and those of the sessions, with 3 for one that has passed
        client = urllib.parse.unquote(re.sub(r"/x/\.\.|\?.*", "", sent)).replace("//", "/")
        for i, (path, session) in enumerate(zip(paths, sessions)):
            earlier = [f"3:{path}" for path in paths[:i]]
            if paths[0] != client:
                earlier.insert(0, f"0:{client}")
            start = session[0]
            got = urllib.parse.unquote(start.fields["parsed_uri"]), start.earlier
            check(got == (path, earlier), sent, "has the paths", got, "in the session", i)
            # Only a pass after a session of the same request is a further one, so that the first one counts as a request
            check(start.fields["flags"] == str(int(i > 0)) and bool(done(session)[0] & FURTHER) == (i > 0), sent, "has the flags", start)
        if server is not None:
            until(10, f"the server has {server}", lambda: behind_saw(server))
    # nginx refuses a request without a host before it looks for a location, and the page for it is the first one
    with setup.nginx.connect() as s:
        s.sendall(b"GET /x/../bad//a%20b?q=1 HTTP/1.1\r\nX-Peer: head=pass\r\n\r\n")
        check(read_answer(s)[0] == 400, "a request without a host")
    session, = setup.peer.finished("/bad//")
    got = session[0].fields["parsed_uri"], session[0].earlier, session[0].fields["flags"]
    check(got == ("/new/bad", ["0:/bad/a b"], "0"), "a request without a host has", got)
    # Only the last pass has the status that the client gets
    check(setup.nginx.request("/refused/a", "head=pass")[0] == 401, "the status of a login")
    check([done(session)[2] for session in setup.peer.finished("/refused/a", 2)] == [0, 401], "the statuses are wrong")
    setup.finish()
    setup.remove()
    # An older agent gets the path of the client, as it always did
    setup = Setup(redirects(), mode="no-paths")
    for sent in "/try/a", "/last/a", "/refused/a":
        setup.nginx.request(sent, "head=pass")
        for session in setup.peer.finished(sent, 1 if sent == "/last/a" else 2):
            check(session[0].fields["parsed_uri"] == sent and not session[0].earlier, sent, "has the start", session[0])
    check([done(session)[2] for session in setup.peer.finished("/refused/a", 2)] == [401, 401], "the statuses are wrong")
    check(len(setup.peer.began()) == 2, "the greetings are", len(setup.peer.began()))
    setup.finish()

def a_slow_agent_does_not_meet_the_time_of_the_client():
    setup = Setup(bodies(http="client_body_timeout 1s;"))
    asked = [(protocol, f"/{mode}/time/{protocol}/{mode}", GO + "later=2000", Body(size=100000))
             for protocol in PROTOCOLS for mode in ("on", "off")]
    answers = together(setup.nginx.upload, asked)
    check([a[0] for a in answers] == [200] * len(asked), "the statuses are", [a[0] for a in answers])
    setup.finish_with(passed=len(asked))

class Stopped:
    """The only worker stands still, so everything that comes meanwhile is there in one round of its events"""
    def __init__(self, nginx):
        self.nginx, (self.worker,) = nginx, nginx.workers()

    def __enter__(self):
        docker("exec", self.nginx.name, "sh", "-c", f"kill -STOP {self.worker}")

    def __exit__(self, *failure):
        docker("exec", self.nginx.name, "sh", "-c", f"kill -CONT {self.worker}")

def begin_upload(s, path, peer, length, body):
    s.sendall(f"POST {path} HTTP/1.1\r\nHost: a.example.com\r\nX-Peer: {peer}\r\nContent-Length: {length}\r\n\r\n".encode() + body)

def a_client_that_stops_meets_its_time():
    setup = Setup(bodies(http="client_body_timeout 4s;"))
    data = CHUNK * 5
    for i in range(3):
        with setup.nginx.connect(10) as s:
            path = f"/steps/stops/{i}"
            begin_upload(s, "/off" + path, GO + "clear=4000000; more=2000", 10 << 20, data[:4070000])
            until(2, "the cleared bytes are at the server", lambda: 4000000 in parts_at_server(path))
            # The rest is cleared together with bytes that are new, and then the client sends nothing more
            with Stopped(setup.nginx):
                s.sendall(data[4070000:4300000])
                time.sleep(2)
            # nginx ends a connection without an answer if it is the client that does nothing
            check(s.recv(1) == b"", "there is an answer")
            until(5, "the request is in the log", lambda: setup.nginx.statuses("/off" + path) == [408])
    setup.finish_with(aborted=3)

def an_answer_does_not_wait_for_the_client():
    """The client pauses in its body, and the answer is there at once"""
    # The name of the second server is never found, because no resolver is there
    setup = Setup(bodies(http="waf_agent_down block; resolver 127.0.0.1:5353; resolver_timeout 10s;", more=f"""
        location /both/ {{ {RUST} proxy_request_buffering off; proxy_buffering off; {BEHIND} }}
        location /far/ {{ {RUST} proxy_request_buffering off; set $far far.example.com; proxy_pass http://$far:8080; }}"""))
    setup.nginx.start_curl()

    def paused(protocol, mode, kind):
        path = f"/{mode}/paused/{protocol}/{mode}/{kind}"
        peer = GO + ("early=block; at=1; later=300; status=406" if kind == "block" else "leave=1")
        status = 406 if kind == "block" else 503
        if protocol == "3":
            url, same = setup.nginx.curl_target(protocol)
            command = shlex.join(["curl", "-sk", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}", *same,
                                  "-H", f"X-Peer: {peer}", "-X", "POST", "-T", ".", url + path])
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                got = pool.submit(docker, "exec", setup.nginx.curl_container, "sh", "-c",
                                  f"{{ head -c 4000 /data/chunk; sleep 4; }} | {command}", fails=True)
                # curl does not always read while it waits for more to send
                until(2, "the request is in the log", lambda: setup.nginx.statuses(path) == [status])
                check(not got.done() and got.result().stdout == str(status), path, "gives", got.result().stdout)
            return
        with setup.nginx.connect(10) as s:
            if protocol == "2":
                begin_stream(s, path, peer, CHUNK[:4000], False)
                seconds, got = timed(read_stream, s, False)
                # 0 says that the stream has ended without an error, and that the rest of the body is not needed
                check(got == (status, 0) and seconds < 2, path, "gives", got, "after", seconds)
                return
            begin_upload(s, path, peer, 200000, CHUNK[:4000])
            seconds, (got, _, content) = timed(read_answer, s)
            check(got == status and seconds < 2, path, "gives", got, "after", seconds)
            # The client can send the rest, and the connection ends without an error
            s.sendall(CHUNK[4000:200000])
            s.shutdown(socket.SHUT_WR)
            left = b"".join(iter(lambda: s.recv(65536), b""))
            check(content == left == b"", path, "gives more than one answer", content, left)

    for kind in "block", "down":
        # The end of the connection to the peer is for all requests that wait
        # Before nginx has reached the server, it gives nothing of a body on with HTTP/2, and otherwise only its first bytes
        together(paused, [(protocol, mode, kind) for protocol in PROTOCOLS for mode in ("on", "off", "far")
                          if (protocol, mode) != ("2", "far")])
        until(10, "it connects again", lambda: setup.nginx.request("/x", "head=block")[0] == 403)
    # After the header of the server, only the connection can end
    for peer in "early=block; at=3000; later=300", "leave=3000":
        with setup.nginx.connect(10) as s:
            begin_upload(s, "/both/paused", GO + peer, 200000, CHUNK[:2000])
            data = b""
            while b"first" not in data:
                part = s.recv(65536)
                check(part, "the connection was closed", data)
                data += part
            s.sendall(CHUNK[2000:4000])
            seconds, rest = timed(lambda: b"".join(iter(lambda: s.recv(65536), b"")))
            check(seconds < 2 and b"HTTP/1.1" not in rest and b"0\r\n\r\n" not in data + rest, peer, "gives", seconds, data, rest)
        until(10, "it connects again", lambda: setup.nginx.request("/x", "head=block")[0] == 403)
    setup.finish()

def an_answered_connection_ends_in_time():
    setup = Setup(bodies(http="lingering_timeout 1s;"))
    before = len(descriptors(setup.nginx))
    with setup.nginx.connect(10) as s:
        begin_upload(s, "/off/early/100000/1000", GO + "later=6000", 200000, CHUNK[:150000])
        until(2, "the request is at the server", lambda: behind_saw("/early/100000/1000"))
        # The end of the body and the answer of the server come together, and the client keeps its connection
        with Stopped(setup.nginx):
            s.sendall(CHUNK[150000:200000])
            time.sleep(2)
        check(read_answer(s)[0] == 503, "the answer is wrong")
        until(4, "nginx closes the connection", lambda: len(descriptors(setup.nginx)) <= before)
    setup.finish_with(passed=1)

def room_that_has_come_counts_before_the_time():
    setup = Setup(bodies(timeout="1s"))
    body = Body(size=100000)
    # Either there is room now, or the peer says once more that the request waits
    for name, peer in ("room", "room=20000; room-after=700"), ("wait", "room=20000; room-after=2500; tell=300"):
        for mode in "on", "off":
            path = f"/comes/{name}/{mode}"
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                answer = pool.submit(setup.nginx.upload, "1", f"/{mode}{path}", GO + peer, body)
                until(5, "it waits", lambda: any(body_of(session)[0] == 20000 for session in setup.peer.sessions(path)))
                time.sleep(0.4)
                # The time is over when the worker goes on, and nginx looks at the times first then
                with Stopped(setup.nginx):
                    time.sleep(1.2)
                check(answer.result()[0] == 200, "the status is", answer.result())
            session, = setup.peer.finished(path)
            check(body_of(session) == (body.length, body.crc()) and done(session) == (ENDED, 1, 200),
                  path, "has", body_of(session), done(session))
    setup.finish_with(passed=4)

def the_ring_is_full_for_a_while():
    # The three pauses can come one after the other, so together they take 3 s
    setup = Setup(bodies(timeout="10s"))
    body = Body(size=30 << 20)
    asked = [("1", f"/{mode}/full/{i}", GO + "rest=1000; at=5000000", body)
             for i, mode in enumerate(("on", "off", "on"))]
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        large = pool.submit(together, setup.nginx.upload, asked)
        until(10, "the first one rests", lambda: any(body_of(s)[0] >= 5000000 for s in setup.peer.sessions("/full/")))
        small = together(setup.nginx.request, [(f"/small/{i}", "head=block") for i in range(100)])
        check([a[0] for a in small] == [403] * 100, "the small ones are", [a[0] for a in small])
        check([a[0] for a in large.result()] == [200] * 3, "the large ones are", [a[0] for a in large.result()])
    for i in range(3):
        session, = setup.peer.finished(f"/full/{i}")
        check(body_of(session) == (body.length, body.crc()) == behind_got(f"/full/{i}")[0][::2], "upload", i, "is not the same")
    setup.finish_with(passed=3, blocked=100)
    setup.remove()
    # Longer than the time of a step, although other sessions get their verdicts
    setup = Setup(bodies(timeout="1s"))
    answers = together(setup.nginx.upload, [("1", f"/{mode}/longer/{mode}", GO + "rest=3000; at=5000000", body) for mode in ("on", "off")])
    check([a[0] for a in answers] == [200] * 2, "the statuses are", [a[0] for a in answers])
    for mode in "on", "off":
        check(behind_got(f"/longer/{mode}") == [(body.length, 1, body.crc())], "the server got", behind_got(f"/longer/{mode}"))
        session, = setup.peer.finished(f"/longer/{mode}")
        check(done(session)[:2] == (2, 0), "done is", done(session))
    setup.finish_with(down_full=2)

def memory_of(nginx, name="VmRSS"):
    """The memory of the only worker in KiB"""
    worker, = nginx.workers()
    return int(re.search(rf"{name}:\s+(\d+) kB", docker("exec", nginx.name, "cat", f"/proc/{worker}/status").stdout)[1])

def all_memory_of(nginx):
    """What the kernel says about the memory of the only worker, without the names of the units"""
    worker, = nginx.workers()
    text = docker("exec", nginx.name, "sh", "-c", f"cat /proc/{worker}/status; getconf PAGESIZE").stdout
    return " ".join(re.findall(r"^(?:Vm(?:Size|HWM|RSS|Data)|Rss\w+):\s+\d+|^\d+$", text, re.M))

def a_slow_server_does_not_fill_the_memory():
    setup = Setup(bodies())
    check(setup.nginx.upload("1", "/off/warm", GO, Body(size=1000000))[0] == 200, "the first one")
    before = memory_of(setup.nginx)
    body = Body(size=200 << 20)
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        for i, peer in enumerate((GO, "head=pass")):
            answer = pool.submit(setup.nginx.upload, "1", f"/off/slowly/{i}", peer, body, seconds=120)
            most = before
            while not answer.done():
                most = max(most, memory_of(setup.nginx))
                time.sleep(0.2)
            check(answer.result()[0] == 200 and behind_got(f"/slowly/{i}") == [(body.length, 1, body.crc())], "the server got it wrong")
            # AddressSanitizer keeps memory that is free
            check(IS_ASAN or most - before < 32 * 1024, "the memory grew by", most - before, "KiB")
    setup.finish_with(passed=3)

def many_uploads_do_not_fill_the_memory():
    # The peer does not read for a while, and the clients are fast
    setup = Setup(bodies(timeout="20s"))
    check(setup.nginx.upload("1", "/off/warm", GO, Body(size=1000000))[0] == 200, "the first one")
    before = most = memory_of(setup.nginx)
    body = Body(size=12 << 20)
    asked = [("1", f"/off/many/{i}", GO + ("rest=3000; at=2000000" if i == 0 else ""), body) for i in range(40)]
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        answers, seen, begin = pool.submit(together, setup.nginx.upload, asked), [], time.monotonic()
        while not answers.done():
            now = memory_of(setup.nginx)
            seen.append((round(time.monotonic() - begin, 1), now - before))
            if now > most:
                most, parts = now, all_memory_of(setup.nginx)
            time.sleep(0.1)
        check([a[0] for a in answers.result()] == [200] * 40, "the statuses are", [a[0] for a in answers.result()])
    for i in range(40):
        check(behind_got(f"/many/{i}") == [(body.length, 1, body.crc())], "upload", i, "is not the same")
    check(most - before < 48 * 1024, "the memory grew by", most - before, "KiB:", seen, parts)
    setup.finish_with(passed=41)

def memory_goes_back_during_an_upload():
    setup = Setup(bodies(timeout="20s"))
    check(setup.nginx.upload("1", "/off/warm", GO, Body(size=1000000))[0] == 200, "the first one")
    before = memory_of(setup.nginx)
    # Nothing is cleared for a second, and after that everything. The client goes on slowly.
    body = Body(size=10 << 20, end=b"a" * 100000)
    with setup.nginx.connect(60) as s:
        begin_upload(s, "/off/held", GO + "clear=1000; more=1000", body.length, b"".join(body.middle()))
        # Some free blocks stay with the worker
        until(20, "nginx keeps the body", lambda: memory_of(setup.nginx) - before > 8 * 1024)
        until(20, "the memory is free again", lambda: memory_of(setup.nginx) - before < 6 * 1024)
        s.sendall(body.end)
        check(read_answer(s)[0] == 200, "the status")
    check(behind_got("/held") == [(body.length, 1, body.crc())], "the server got", behind_got("/held"))
    setup.finish_with(passed=2)

def memory_goes_back_after_an_early_pass():
    setup = Setup(bodies(timeout="20s"))
    check(setup.nginx.upload("1", "/off/warm", GO, Body(size=1000000))[0] == 200, "the first one")
    before = memory_of(setup.nginx)
    # The verdict comes when so much is held here, and the client goes on slowly
    body = Body(size=10 << 20, end=b"a" * 100000)
    with setup.nginx.connect(60) as s:
        begin_upload(s, "/off/steps/early", GO + f"clear=1000; early=pass; at={body.size}", body.length, b"".join(body.middle()))
        until(20, "the server has what was held", lambda: body.size in parts_at_server("/steps/early"))
        most = memory_of(setup.nginx, "VmHWM") - before
        check(most > 8 * 1024, "nginx has held only", most, "KiB")
        until(10, "the memory is free again", lambda: memory_of(setup.nginx) - before < 6 * 1024)
        s.sendall(body.end)
        check(read_answer(s)[0] == 200, "the status")
    check(behind_got("/steps/early") == [(body.length, 1, body.crc())], "the server got", behind_got("/steps/early"))
    setup.finish_with(passed=2)

class Words(Body):
    """A body whose words of 8 bytes say which request they belong to and where they are, for frames.c"""
    def __init__(self, number, size):
        super().__init__(size=size)
        words = array.array("Q", range(number << 48, (number << 48) + size // 8))
        words.byteswap()
        self.content = words.tobytes()

    def middle(self):
        yield self.content

def a_block_stays_until_it_is_sent():
    # nginx has a small buffer for the connection to the server, so frames of its own wait for it
    where = {"grpc": "grpc_pass grpc://frames:8080;",
             "proxy": "proxy_http_version 2; proxy_request_buffering off; proxy_pass http://frames:8080;"}
    server = Container("frames", NGINX_IMAGE, "-v", f"{DIR}/frames:/frames:ro", "--network-alias", "frames",
                       "--entrypoint", "/frames", command=["8080"], memory="64m")
    try:
        until(30, "the server starts", lambda: "ready" in server.read())
        setup = Setup(configuration(more="".join(f"location /{name} {{ {RUST} {how} }}\n" for name, how in where.items())),
                      options=["--sysctl", "net.ipv4.tcp_wmem=4096 16384 16384"])
        size, numbers = 4 << 20, itertools.count(1)
        for name in where:
            mine = [next(numbers) for _ in range(6)]
            answers = together(setup.nginx.upload, [("1", f"/{name}/{number}", GO, Words(number, size)) for number in mine])
            check([a[0] for a in answers] == [200] * len(mine), name, "answers", [a[0] for a in answers])

            def ends():
                got = dict(re.findall(r"^end (\d+) (.*)$", server.read("out"), re.M))
                return [got[str(number)] for number in mine] if all(str(number) in got for number in mine) else None

            got = until(20, "the server has all bodies", ends)
            check(got == [f"bytes={size} wrong=0 foreign=0"] * len(mine), name, "gives", got)
        setup.finish_with(passed=12)
    finally:
        server.remove()

def the_agent_goes_in_the_middle_of_a_body():
    for down, status in ("pass", 200), ("block", 503):
        setup = Setup(bodies(location=RUST, http=f"waf_agent_down {down};"))
        for protocol in PROTOCOLS:
            for mode in "on", "off":
                path = f"/gone/{down}/{protocol}/{mode}"
                body = Body(size=3 << 20, pieces=3, pause=0.2)
                got = setup.nginx.upload(protocol, f"/{mode}{path}", GO + "clear=100000; leave=2000000", body)[0]
                check(got == status, path, "gives", got)
                if down == "pass":
                    check(behind_got(path) == [(body.length, 1, body.crc())], "the server got", behind_got(path))
                else:
                    check(not behind_saw(path) or behind_got(path)[0][1] == 0, "a request without a verdict is complete")
                until(10, "it connects again", lambda: setup.nginx.request("/x", "head=block")[0] == 403)
        counters = setup.finish()
        check(counters["down_lost"] == 2 * len(PROTOCOLS), "the counters are", counters)
        setup.remove()

def upload_all(setup, uploads, threads):
    """Each upload has a name, a protocol, a mode, what the peer does, a body and options"""
    def one(name, protocol, mode, peer, body, **options):
        path = f"/{name}/{protocol}/{mode}/{int(options.get('with_length', True))}"
        status = setup.nginx.upload(protocol, f"/{mode}{path}", GO + peer, body, **options)[0]
        check(status == 200, path, "gives", status)
        check(behind_got(path) == [(body.length, 1, body.crc())], path, "is at the server", behind_got(path), "and not", body.length)
    together(lambda upload: one(*upload[:5], **upload[5]), [(upload,) for upload in uploads], threads)

def uploads_arrive_unchanged():
    # nginx keeps a connection of HTTP/3 that curl has left for more than a minute, with a place for each of its streams
    setup = Setup(bodies(timeout="1s", connections=4096))
    options = {"headers": FORM, "seconds": 240}
    each = [(protocol, mode) for protocol in PROTOCOLS for mode in ("on", "off")]
    # 3 MiB over 3 minutes, beside all others
    slow = [("slow", *place, "", multipart(3 << 20, pieces=180, pause=1), options) for place in each]
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        slow = pool.submit(upload_all, setup, slow, len(slow))
        upload_all(setup, [("photo", *place, "", multipart(20 << 20), options) for place in each], 2)
        upload_all(setup, [("photo", *place, "", multipart(20 << 20), {**options, "with_length": False}) for place in each], 2)
        upload_all(setup, [(f"part{i}", *place, "early=pass; at=65536", Body(size=10 << 20), {"method": "PUT"})
                           for place in each for i in range(50)], 6)
        slow.result()
    setup.finish_with(passed=len(each) * 53)

def large_uploads_arrive_unchanged():
    options = {"headers": FORM, "seconds": 500}
    for protocol in PROTOCOLS:
        for mode in "on", "off":
            for name, peer, body, more in (("video", "", multipart(1 << 30), options),
                                           ("put", "early=pass; at=65536", Body(size=1 << 30), {"method": "PUT", "seconds": 500})):
                setup = Setup(bodies(), options=["--tmpfs", "/tmp:size=2g"], memory="2g")
                seconds, _ = timed(upload_all, setup, [(f"{name}-large", protocol, mode, peer, body, more)], 1)
                print(f"  {name} over HTTP/{protocol}, buffering {mode}: {seconds:.1f} s", flush=True)
                setup.finish_with(passed=1)
                setup.remove()

def measure_uploads():
    """1 GiB with and without the module, and 64 MiB on a line with a delay. The middle one of RUNS in the environment
    counts, 3 without it"""
    runs = int(os.environ.get("RUNS", 3))
    print("  protocol buffering body       MiB/s without, with; highest memory of the worker in MiB without, with")
    for protocol, delay in [(p, d) for p, d in (("1", 0), ("2", 0), ("2", 30)) if p in PROTOCOLS]:
        size = 1 << (26 if delay else 30)
        for mode in "on", "off":
            for name, peer, body in ("put", "early=pass; at=65536", Body(size=size)), ("multipart", "", multipart(size)):
                results = []
                for engine in "cp-nano-nginx-attachment off;", RUST:
                    setup = Setup(bodies().replace(RUST, engine), options=["--tmpfs", "/tmp:size=2g"],
                                  memory="2g")
                    url, same = setup.nginx.curl_target(protocol)
                    if delay:
                        docker("run", "--rm", "--label", LABEL, "--memory", "64m", "--cap-add", "NET_ADMIN", "--network",
                               f"container:{setup.nginx.name}", "alpine:3", "sh", "-c", "apk add -q iproute2-tc && "
                               f"tc qdisc add dev lo root netem delay {delay // 2}ms limit 100000")
                    speeds = []
                    for i in range(runs):
                        command = shlex.join(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{speed_upload}", *same,
                                              "-H", f"X-Peer: {GO}sum=0; {peer}", "-H", f"Content-Length: {body.length}",
                                              "-H", "Transfer-Encoding:", "-T", "-",
                                              f"{url}/{mode}/measure/{i}"])
                        out = docker("exec", setup.nginx.curl_container, "sh", "-c", f"{body.shell()} | {command}", timeout=600).stdout
                        check(out.startswith("200 "), "curl gives", out)
                        speeds.append(float(out.split()[1]) / (1 << 20))
                    results.append((sorted(speeds)[runs // 2], memory_of(setup.nginx, "VmHWM") / 1024))
                    setup.remove()
                print(f"  HTTP/{protocol} {delay:2} ms {mode:3} {name:9} {results[0][0]:6.0f} {results[1][0]:6.0f} "
                      f"({100 * results[1][0] / results[0][0]:.0f} %)   {results[0][1]:.0f} {results[1][1]:.0f}", flush=True)

CASES = [
    wrong_directives_are_refused, a_warning_names_the_location, the_messages_have_their_fields,
    a_blocked_head_needs_no_body, each_form_over_each_protocol,
    a_request_without_a_body_takes_either_step, the_agent_is_not_there, a_silent_agent_costs_the_time_once,
    other_requests_go_on, too_long_is_refused, satisfy_any_does_not_skip_the_check, error_page_does_not_replace_the_answer,
    an_answer_is_not_stored, a_further_pass_is_a_session, a_pass_after_the_answer_ends, new_requests_wait_for_the_greeting,
    a_reload_keeps_the_waiting_requests, a_reload_keeps_the_bodies_that_wait_for_room,
    an_old_worker_gives_its_place_back, the_end_of_a_worker_waits_for_the_registration_thread, a_client_that_leaves_frees_everything,
    a_client_can_close_its_sending_side,
    an_answer_that_is_not_valid_ends_the_connection, many_verdicts_at_once, a_chatty_agent_leaves_time_for_others,
    an_old_agent_is_logged_once, an_older_agent_gets_the_whole_body,
    rust_sites_need_no_cpp_agent, the_old_engine_starts_only_if_a_location_uses_it,
    a_request_to_a_server_itself_starts_the_old_engine, without_the_engine_nothing_is_opened, the_numbers_add_up,
    a_body_waits_for_its_verdict, a_body_waits_for_room, the_end_of_a_stream_can_come_on_its_own,
    a_small_body_without_a_length_is_examined, a_field_after_a_file_is_examined,
    only_cleared_bytes_go_on, a_blocked_body_ends_the_connection_to_the_server,
    a_block_after_the_answer_of_the_server_sends_no_second_header, the_next_request_is_read_from_its_start,
    an_early_pass_sends_nothing_more, an_early_answer_of_the_server_passes, streams_are_not_held_back,
    a_refused_login_reads_no_body, a_named_location_gets_the_body_again,
    a_later_part_of_an_earlier_body_does_not_go_on, the_path_is_the_one_that_led_to_the_location,
    a_slow_agent_does_not_meet_the_time_of_the_client, a_client_that_stops_meets_its_time,
    an_answer_does_not_wait_for_the_client, an_answered_connection_ends_in_time, room_that_has_come_counts_before_the_time,
    the_ring_is_full_for_a_while,
    a_slow_server_does_not_fill_the_memory, many_uploads_do_not_fill_the_memory, memory_goes_back_during_an_upload,
    memory_goes_back_after_an_early_pass, a_block_stays_until_it_is_sent, the_agent_goes_in_the_middle_of_a_body, uploads_arrive_unchanged,
]
# These need much memory or much time, so they only run by their names
ON_REQUEST = [large_uploads_arrive_unchanged, measure_uploads]
unknown = set(WANTED) - {case.__name__ for case in CASES + ON_REQUEST}
if unknown:
    sys.exit(f"there is no case {unknown}")

pull(NGINX_IMAGE)
behind = Container("behind", NGINX_IMAGE, "-v", f"{DIR}/behind:/behind:ro", "--network-alias", "behind",
                   "--entrypoint", "/behind", command=["8080"])
until(30, "the server behind starts", lambda: "ready" in behind.read())

failures = []
for case in CASES + ON_REQUEST:
    if case.__name__ not in WANTED and (WANTED or case in ON_REQUEST):
        continue
    begin = time.monotonic()
    try:
        case()
        for setup in current:
            check(setup.peer is None or setup.peer.running() or setup.peer.process.returncode == 137, "the peer has ended")
            for line in setup.nginx.read().split("\n"):
                check("[alert]" not in line and "[emerg]" not in line and "exited on signal" not in line, line)
        print(f"ok    {case.__name__} ({time.monotonic() - begin:.0f} s)", flush=True)
    except Exception as failure:
        failures.append(case.__name__)
        print(f"WRONG {case.__name__}: {type(failure).__name__}: {str(failure)[:3000]}", flush=True)
        for setup in current[-1:]:
            for title, text in (("nginx", setup.nginx.read()), ("peer, connections", setup.peer.read() if setup.peer else ""),
                                ("peer, messages", setup.peer.read("out") if setup.peer else "")):
                print(f"  --- {title}")
                print("\n".join("  " + line[:300] for line in text.split("\n")[-20:]), flush=True)
    for setup in current:
        setup.remove()
    current.clear()

if IS_ASAN:
    reports = 0
    # The reports belong to the users of the containers
    docker("run", "--rm", "--label", LABEL, "--memory", "256m", "-v", f"{ASAN_DIR}:/asan", "--entrypoint", "chown", NGINX_IMAGE,
           "-R", f"{os.getuid()}:{os.getgid()}", "/asan")
    for path in (os.path.join(folder, name) for folder, _, names in os.walk(ASAN_DIR) for name in names):
        with open(path, errors="replace") as file:
            for report in re.split(r"^=+$", file.read(), flags=re.M):
                # The decider has no thread of its own, so only the main thread counts
                reports += "ERROR: AddressSanitizer" in report and re.search(r"\bT0\b", report) is not None or \
                    "ERROR: LeakSanitizer" in report and "decider" in report
    print(f"AddressSanitizer: {reports} reports; the folder is {ASAN_DIR}")
    if reports:
        failures.append("AddressSanitizer")

print("failed: " + ", ".join(failures) if failures else "all cases are right")
sys.exit(bool(failures))
EOF2
python3 -Iu "$dir/driver.py" "$dir" "$label" "$@"
