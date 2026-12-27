#!/bin/bash
# Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.
#
# The nginx module with peer.c in place of oas-agent, and behind.c as the server behind. No C++ agent is needed.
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
  "$here/../../ngx_cp_observer_ring.c" -o "$dir/peer"
cc -std=c11 -Wall -Wextra -Werror -O2 -static "$here/behind.c" -o "$dir/behind" -pthread
mkdir "$dir/tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=a.example.com \
  -keyout "$dir/tls/key.pem" -out "$dir/tls/cert.pem" 2>/dev/null
chmod -R a+rX "$dir"
docker network create --label "$label" "$label" >/dev/null

cat > "$dir/driver.py" <<'EOF2'
import collections, concurrent.futures, os, re, socket, subprocess, sys, time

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
    return ["-v", f"{folder}:/asan", "-e",
            "ASAN_OPTIONS=halt_on_error=0:suppress_equal_pcs=0:detect_odr_violation=0:log_path=/asan/report"]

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

Message = collections.namedtuple("Message", "at connection session kind fields headers")

class Peer(Container):
    def __init__(self, folder, mode="answer", name="socket", other=None):
        command = [mode, f"/run/oas/{name}"] + ([f"/run/oas/{other}"] if other else [])
        super().__init__("peer", NGINX_IMAGE, "-v", f"{DIR}/peer:/peer:ro", "-v", f"{folder}:/run/oas",
                         "--entrypoint", "/peer", command=command)
        until(30, "the peer starts", lambda: "ready" in self.read())

    def messages(self):
        result = []
        for line in self.read("out").split("\n")[:-1]:
            at, connection, session, kind, *rest = line.split(" ")
            pairs = [part.split("=", 1) for part in rest]
            headers = [v.split(":", 1) for k, v in pairs if k == "header"]
            result.append(Message(int(at), int(connection), int(session), kind, dict(pairs), headers))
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
        last = {processes[m.connection]: m.fields for m in self.messages() if m.kind == COUNTERS}
        return {name: sum(int(fields[name]) for fields in last.values()) for name in ("sessions", "open", *COUNTED)}

def kinds(session):
    return [message.kind for message in session]

def done(session):
    return tuple(int(session[-1].fields[name]) for name in ("flags", "verdict", "status"))

# ---------------------------------------------------------------- nginx

RUST = "waf_engine rust; waf_tag lab;"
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
    def __init__(self, folder, conf, options=()):
        path = os.path.join(folder, "nginx.conf")
        with open(path, "w") as file:
            file.write(conf)
        os.chmod(path, 0o644)
        super().__init__(
            "nginx", NGINX_IMAGE, "-p", "127.0.0.1::80", "-v", f"{path}:/etc/nginx/nginx.conf:ro",
            "-v", f"{folder}:/run/oas", "-v", f"{DIR}/tls:/tls:ro", *report_options(), *options,
            memory="1536m" if IS_ASAN else "1g")
        self.curl_container = None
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

    def curl(self, protocol, path, peer="", *options, seconds=20, beside=None):
        """The same with curl over one of the protocols. beside is a second request at the same time on the connection"""
        if self.curl_container is None:
            pull(CURL_IMAGE)
            name = self.name + "-curl"
            docker("run", "-d", "--rm", "--name", name, "--label", LABEL, "--network", f"container:{self.name}",
                   "--memory", "128m", "--memory-swap", "128m", "--entrypoint", "sleep", CURL_IMAGE, "100000")
            self.curl_container = name
        url = "https://a.example.com" if protocol == "3" else "http://a.example.com"
        how = {"1": "--http1.1", "2": "--http2-prior-knowledge", "3": "--http3-only"}[protocol]
        same = [how, "--resolve", "a.example.com:443:127.0.0.1", "--resolve", "a.example.com:80:127.0.0.1"]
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

    def __init__(self, conf=None, mode="answer", other=None, options=()):
        Setup.count += 1
        self.folder = os.path.join(DIR, f"case{Setup.count}")
        os.mkdir(self.folder)
        os.chmod(self.folder, 0o755)
        self.peer = Peer(self.folder, mode, other=other) if mode else None
        self.nginx = Nginx(self.folder, conf or configuration(), options)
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
    off = "cp-nano-nginx-attachment off;"
    for line in ((path, "", off + "waf_engine rust;"), (path + off, "", "waf_engine rust;"), (path + "waf_engine rust;", off, "")):
        accepted, text = nginx_t(*line)
        check(accepted and text.count("nginx: [warn]") == 1 and "waf_engine" in text, line, "gives", text)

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
    # A body that cannot be judged yet does not pass
    status, _, _ = nginx.request("/upload/3", "head=go", method="POST", body=b"a" * 10)
    check(status == 503 and not behind_saw("/upload/3"), "the status is", status)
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

def an_answer_that_is_not_valid_ends_the_connection():
    names = ("short", "kind", "twice", "cleared-first", "cleared-too-much", "position")
    setup = Setup(configuration(location=RUST + "waf_agent_down block;"))
    for i, name in enumerate(names):
        seconds, answer = timed(setup.nginx.request, f"/bad/{name}", f"bad={name}; head=go; end=pass")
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

CASES = [
    wrong_directives_are_refused, the_messages_have_their_fields, a_blocked_head_needs_no_body, each_form_over_each_protocol,
    a_request_without_a_body_takes_either_step, the_agent_is_not_there, a_silent_agent_costs_the_time_once,
    other_requests_go_on, too_long_is_refused, satisfy_any_does_not_skip_the_check, error_page_does_not_replace_the_answer,
    an_answer_is_not_stored, a_further_pass_is_a_session, a_pass_after_the_answer_ends, new_requests_wait_for_the_greeting,
    a_reload_keeps_the_waiting_requests,
    an_old_worker_gives_its_place_back, a_client_that_leaves_frees_everything,
    an_answer_that_is_not_valid_ends_the_connection, many_verdicts_at_once, an_old_agent_is_logged_once,
    rust_sites_need_no_cpp_agent, without_the_engine_nothing_is_opened, the_numbers_add_up,
]
unknown = set(WANTED) - {case.__name__ for case in CASES}
if unknown:
    sys.exit(f"there is no case {unknown}")

pull(NGINX_IMAGE)
behind = Container("behind", NGINX_IMAGE, "-v", f"{DIR}/behind:/behind:ro", "--network-alias", "behind",
                   "--entrypoint", "/behind", command=["8080"])
until(30, "the server behind starts", lambda: "ready" in behind.read())

failures = []
for case in CASES:
    if WANTED and case.__name__ not in WANTED:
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
