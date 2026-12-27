#!/bin/bash
# Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.
#
# The nginx module with the C++ agent, and peer.c in place of oas-agent.
#   run.sh <agent image> <nginx image> [case...]
# Without names, all cases run. answers_do_not_change:MODE is one mode of the peer. Each case has a new nginx and a new peer.
# ROUNDS in the environment is the number of requests of each kind in the cases about bodies that come later, 3 without it.
# replies.c and Dockerfile.asan are the ones in ../module.
# With the image of Dockerfile.asan, each report of AddressSanitizer is a failure, and their folder is kept.
# nginx does not free everything at its end, so a report about that only counts if it names the observer.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: run.sh <agent image> <nginx image> [case...]"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
label=observer-test-$$
dir=$(mktemp -d)
clean() {
  containers=$(docker ps -aq --filter "label=$label")
  if [ -n "$containers" ]; then
    # shellcheck disable=SC2086
    docker rm -f -v $containers >/dev/null 2>&1 || true
  fi
  sleep 1
  volumes=$(docker volume ls -q --filter "label=$label")
  # shellcheck disable=SC2086
  [ -z "$volumes" ] || docker volume rm -f $volumes >/dev/null 2>&1 || true
  docker network rm "$label" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

cc -std=c11 -Wall -Wextra -Werror -O2 -static "$here/peer.c" "$here/../../ngx_cp_observer_ring.c" -o "$dir/peer"
# These two work in nginx with any libc, so they are linked with none
cc -std=c11 -Wall -Wextra -Werror -O2 -ffreestanding -fno-stack-protector -fPIC -shared -nostdlib \
  -I "$here/../../../../../core/include/attachments" "$here/../module/replies.c" -o "$dir/replies.so"
cc -std=c11 -Wall -Wextra -Werror -O2 -ffreestanding -fno-stack-protector -fPIC -shared -nostdlib \
  "$here/interrupt.c" -o "$dir/interrupt.so"
docker network create --label "$label" "$label" >/dev/null

cat > "$dir/driver.py" <<'EOF2'
import collections, json, os, re, socket, struct, subprocess, sys, threading, time, zlib

DIR, LABEL, AGENT_IMAGE, NGINX_IMAGE = sys.argv[1:5]
WANTED = sys.argv[5:]
PUBLISHED_IMAGE = "ghcr.io/benerages/openappsec-nginx:latest"
STORAGE_IMAGE = "ghcr.io/benerages/openappsec-smartsync-shared-files:1.1.38-3"
SMARTSYNC_IMAGE = "ghcr.io/benerages/openappsec-smartsync:1.1.38-4"

ATTACK = "/search?id=1'%20OR%201=1--"
ANSWERED, LOST, INSPECTED, BLOCKED_RESPONSE, INTERNAL, WAITED = 1, 2, 4, 8, 16, 32
START, HEADERS, BODY, END, ANSWER, DONE, COUNTERS = "0", "1", "2", "3", "8001", "8002", "8003"
WITHOUT_BODY = [START, HEADERS, END, ANSWER, DONE]
FINAL = ("0", "1")

POLICY = """
policies:
  default: {mode: prevent-learn, practices: [webapp], triggers: [log], custom-response: page}
  specific-rules:
    - {host: "code.example.com", mode: prevent-learn, practices: [webapp], triggers: [log], custom-response: code}
    - {host: "redirect.example.com", mode: prevent-learn, practices: [redirects], triggers: [log], custom-response: page}
    - {host: "response.example.com", mode: prevent-learn, practices: [responses], triggers: [log], custom-response: page}
practices:
  - name: webapp
    web-attacks: {minimum-confidence: high, override-mode: prevent-learn}
  - name: redirects
    web-attacks: {minimum-confidence: high, override-mode: prevent-learn, protections: {open-redirect: prevent}}
  - name: responses
    web-attacks: {minimum-confidence: high, override-mode: prevent-learn, protections: {error-disclosure: prevent}}
log-triggers:
  - name: log
    appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: false}
    log-destination: {cloud: false, stdout: {format: json}}
custom-responses:
  - {name: page, mode: block-page, http-response-code: 406, message-title: Own title, message-body: Own body}
  - {name: code, mode: response-code-only, http-response-code: 403}
"""

def value(content):
    return [{"value": content}]

def handler_configuration(**manager):
    return json.dumps({
        "Logging": {
            "Fog Log URI": value("/api/v1/agents/events/bulk"),
            "Log file name": value("/var/log/nano_agent/cp-nano-http-transaction-handler.log"),
            "NanoService": value("Linux nano agent HTTP Transaction Handler service")},
        "connection": {
            "Nano service API Port Range start": value(12000), "Nano service API Port Range end": value(13000)},
        "message": {"Connection timeout": value(10000000)},
        "HTTP manager": {"Container mode": value(True), **{k.replace("_", " "): value(v) for k, v in manager.items()}}})

TIME_LIMIT = 3

# In the first one the module waits for each verdict. None is the default of the agent.
CONFIGURATIONS = {
    "waiting": handler_configuration(
        NGINX_inspection_mode=1, NGINX_request_processing_timeout_msec=60000),
    "default": None,
    # A request can take so long in the module, and what cannot be examined does not pass
    "closed": handler_configuration(
        NGINX_inspection_mode=1, NGINX_request_processing_timeout_msec=TIME_LIMIT * 1000, Fail_Open_Mode_state=False),
    # The module waits longer for a verdict that comes later than for all other ones, and than a response can take
    "patient": handler_configuration(
        NGINX_inspection_mode=0, Fail_Open_timeout_msec=2000, Fail_Open_wait_timeout_msec=2000,
        NGINX_request_processing_timeout_msec=60000, NGINX_response_processing_timeout_msec=2000,
        NGINX_request_header_thread_timeout_msec=10000, NGINX_request_body_thread_timeout_msec=10000,
        NGINX_response_header_thread_timeout_msec=10000, NGINX_response_body_thread_timeout_msec=2500,
        NGINX_wait_thread_timeout_msec=10000, Hold_verdict_polling_interval_seconds=3),
    "limited": handler_configuration(
        NGINX_inspection_mode=1, NGINX_request_processing_timeout_msec=60000, Max_Sessions_Per_Minute=30),
}

# The agent ends the examination of a body at this size
BODY_LIMIT = 100000
RESPONSE_LIMIT = 20000
for name, result in (("dropping", "Drop"), ("accepting", "Accept")):
    CONFIGURATIONS[name] = handler_configuration(
        NGINX_inspection_mode=1, NGINX_request_processing_timeout_msec=60000,
        Max_Request_Body_Size=BODY_LIMIT, Request_Size_Limit_Verdict=result,
        Max_Response_Body_Size=RESPONSE_LIMIT, Response_Size_Limit_Verdict=result)

class Failure(Exception):
    pass

def check(condition, *what):
    if not condition:
        raise Failure(" ".join(str(w) for w in what))

def until(seconds, what, function):
    """Wait until the function gives something true, and return it"""
    end = time.monotonic() + seconds
    while True:
        result = function()
        if result:
            return result
        check(time.monotonic() < end, "not within", seconds, "s:", what)
        time.sleep(0.1)

def docker(*arguments, fails=False, timeout=120):
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)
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
    # Without suppress_equal_pcs=0 a process writes only the first report for each place in the code, and all calls of
    # memcpy are the same place. nginx and its modules each have some of the same variables, and the library of replies.c
    # comes before the one of AddressSanitizer.
    return ["-v", f"{folder}:/asan", "-e",
            "ASAN_OPTIONS=halt_on_error=0:suppress_equal_pcs=0:detect_odr_violation=0:verify_asan_link_order=0:"
            "log_path=/asan/report"]

# AddressSanitizer needs more memory
NGINX_MEMORY = "4g" if IS_ASAN else "1g"

class Container:
    count = 0

    def __init__(self, role, image, *options, command=(), memory="1g"):
        Container.count += 1
        self.name = f"{LABEL}-{Container.count}-{role}"
        self.log = os.path.join(DIR, self.name)
        with open(self.log + ".out", "wb") as out, open(self.log + ".err", "wb") as err:
            self.process = subprocess.Popen(
                ["docker", "run", "--rm", "--init=false", "--name", self.name, "--label", LABEL, "--network", LABEL,
                 "--memory", memory, "--tmpfs", "/tmp:exec", *options, image, *command],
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

class Agent:
    """The C++ agent with one of the configurations, and the /dev/shm that it shares with nginx"""
    def __init__(self, configuration):
        self.volume = f"{LABEL}-shm-{configuration or 'none'}"
        docker("volume", "create", "--label", LABEL, "--driver", "local", "--opt", "type=tmpfs",
               "--opt", "device=tmpfs", "--opt", "o=size=1g,mode=1777", self.volume)
        self.container = None
        if configuration is None:
            return
        policy = os.path.join(DIR, "policy")
        os.makedirs(policy, exist_ok=True)
        with open(os.path.join(policy, "local_policy.yaml"), "w") as file:
            file.write(POLICY)
        options = ["-e", "autoPolicyLoad=true", "-e", "registered_server=NGINX", "-e", "SHARED_STORAGE_HOST=storage",
                   "-e", "LEARNING_HOST=smartsync", "-e", "TUNING_HOST=storage",
                   "-v", f"{self.volume}:/dev/shm", "-v", f"{policy}:/ext/appsec"]
        if CONFIGURATIONS[configuration]:
            path = os.path.join(DIR, configuration + ".json")
            with open(path, "w") as file:
                file.write(CONFIGURATIONS[configuration])
            options += ["-v", f"{path}:/etc/cp/conf/cp-nano-http-transaction-handler-conf.json"]
        self.container = Container(
            "agent", AGENT_IMAGE, *options, command=["/cp-nano-agent", "--standalone"], memory="6g")
        until(120, "the agent starts", lambda: docker(
            "exec", self.container.name, "test", "-S", "/dev/shm/check-point/cp-nano-attachment-registration",
            fails=True).returncode == 0)

def pull(image):
    """Not within the time that a container has to start"""
    if docker("image", "inspect", image, fails=True).returncode != 0:
        docker("pull", "-q", image, timeout=600)

agents = {}

def agent(configuration):
    if configuration not in agents:
        if configuration is not None and None not in helpers:
            for image in (AGENT_IMAGE, STORAGE_IMAGE, SMARTSYNC_IMAGE):
                pull(image)
            helpers[None] = [
                Container("storage", STORAGE_IMAGE, "--user", "root", "--tmpfs", "/db", "--network-alias", "storage"),
                Container("smartsync", SMARTSYNC_IMAGE, "-e", "SHARED_STORAGE_HOST=storage",
                          "--network-alias", "smartsync")]
        try:
            agents[configuration] = Agent(configuration)
        except Failure as failure:
            agents[configuration] = failure
    if isinstance(agents[configuration], Failure):
        raise agents[configuration]
    return agents[configuration]

helpers = {}

# ---------------------------------------------------------------- peer

Message = collections.namedtuple("Message", "connection session kind fields headers")

class Peer(Container):
    def __init__(self, folder, mode="read"):
        self.mode = mode
        super().__init__("peer", NGINX_IMAGE, "-v", f"{DIR}/peer:/peer:ro", "-v", f"{folder}:/observer",
                         "--entrypoint", "/peer", command=[mode, "/observer/socket"])
        until(30, "the peer starts", lambda: "ready" in self.read())

    def messages(self):
        result = []
        for line in self.read("out").split("\n")[:-1]:
            connection, session, kind, *rest = line.split(" ")
            pairs = [part.split("=", 1) for part in rest]
            headers = [v.split(":", 1) for k, v in pairs if k == "header"]
            result.append(Message(int(connection), int(session), kind, dict(pairs), headers))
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

    def finished(self, text, count):
        """Wait until so many sessions have their done message"""
        def ready():
            sessions = self.sessions(text)
            return sessions if len(sessions) >= count and all(s[-1].kind == DONE for s in sessions) else None
        sessions = until(20, f"{count} sessions of {text} are done", ready)
        check(len(sessions) == count, "there are", len(sessions), "sessions and not", count)
        return sessions

    def began(self):
        """For each connection: number, worker, workers, process"""
        return [tuple(map(int, found)) for found in
                re.findall(r"connection (\d+) began worker=(\d+) workers=(\d+) pid=(\d+)", self.read())]

    def ended(self, side):
        return self.read().count(f"ended by {side}")

    def counters(self, connection=None):
        found = [m for m in self.messages() if m.kind == COUNTERS and connection in (None, m.connection)]
        return {k: int(v) for k, v in found[-1].fields.items()} if found else None

    def right_counters(self, seconds, condition=lambda counters: True):
        """Wait for counters without open sessions that are as expected"""
        def ready():
            c = self.counters()
            return c if c and c["sessions"] == closed(c) and condition(c) else None
        try:
            return until(seconds, "the counters are right", ready)
        except Failure as failure:
            raise Failure(f"{failure}, the last ones are {self.counters()}") from None

def closed(counters):
    return sum(counters[name] for name in ("unsent", "unobserved", "written", "dropped"))

def kinds(session):
    return [message.kind for message in session]

def verdicts(session):
    return [message.fields["verdict"] for message in session if message.kind == ANSWER]

def ids(session):
    return [message.fields["id"] for message in session if message.kind == ANSWER]

def flags(session):
    return int(session[-1].fields["flags"])

# ---------------------------------------------------------------- nginx

SERVER_BEHIND = """
  server {
    listen 127.0.0.1:81;
    cp-nano-nginx-attachment off;
    location / { return 200 "ok $request_method $uri\\n"; }
    location /absent { return 404 "absent"; }
    location /go { return 302 $arg_url; }
    location /failing { return 503 "later"; }
    location /reader/ { proxy_pass http://127.0.0.1:81/; }
    location /files/ { root /observer; default_type text/html; }
  }
"""
SOCKET = "waf_observer_socket /observer/socket;"
OBSERVED = "waf_observer on; waf_tag lab;"
BEHIND = "proxy_pass http://127.0.0.1:81;"

def configuration(http=SOCKET, location=OBSERVED, more="", workers=1, server=""):
    return f"""
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
worker_processes {workers};
events {{}}
http {{
  {http}
  access_log off;
  client_body_buffer_size 32k;
  client_max_body_size 5m;
  server {{
    listen 80;
    {server}
    location / {{ {location} {BEHIND} }}
    {more}
  }}
  {SERVER_BEHIND}
}}
"""

class Nginx(Container):
    def __init__(self, folder, conf, configuration="waiting", image=None, library=None):
        path = os.path.join(folder, "nginx.conf")
        with open(path, "w") as file:
            file.write(conf)
        os.chmod(path, 0o644)
        super().__init__(
            "nginx", image or NGINX_IMAGE, "-p", "127.0.0.1::80", "-v", f"{agent(configuration).volume}:/dev/shm",
            "-v", f"{path}:/etc/nginx/nginx.conf:ro", "-v", f"{folder}:/observer", *report_options(),
            *(["-v", f"{DIR}/{library}:/{library}:ro", "-e", f"LD_PRELOAD=/{library}"] if library else []),
            memory=NGINX_MEMORY)
        address = until(30, "nginx starts", lambda: docker("port", self.name, "80", fails=True).stdout)
        self.port = int(address.split("\n")[0].rsplit(":", 1)[1])
        until(30, "nginx answers", lambda: self.try_status("/"))

    def request(self, method, path, body=None, host="a.example.com", headers=(), seconds=30, pieces=None):
        """One request on a new connection with a time limit: status, headers and body"""
        end = time.monotonic() + seconds
        head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
        head += "".join(f"{name}: {content}\r\n" for name, content in headers)
        if body is not None:
            head += f"Content-Length: {len(body)}\r\n"
        data = b""
        with socket.create_connection(("127.0.0.1", self.port), seconds) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(head.encode() + b"\r\n" + (body or b"" if pieces is None else b""))
            for i in range(0, len(body) if pieces else 0, pieces or 1):
                s.sendall(body[i:i + pieces])
                time.sleep(0.002)
            while True:
                s.settimeout(max(0.01, end - time.monotonic()))
                part = s.recv(65536)
                if not part:
                    break
                data += part
        check(b"\r\n\r\n" in data, "there is no answer to", method, path)
        head, _, content = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        return int(lines[0].split()[1]), [tuple(line.split(": ", 1)) for line in lines[1:]], content

    def try_status(self, path, host="a.example.com"):
        try:
            return self.request("GET", path, host=host, seconds=10)[0]
        except (OSError, Failure):
            return 0

    def wait_for_agent(self, times=5, seconds=120):
        """nginx lets requests through until it has registered with the agent"""
        def blocked():
            return all(self.try_status(path) == status for _ in range(times) for path, status in ((ATTACK, 406), ("/", 200)))
        until(seconds, "an attack is blocked", blocked)

    def workers(self):
        processes = docker("exec", "--privileged", self.name, "sh", "-c",
                           "for p in /proc/[0-9]*; do echo $p $(tr '\\0' ' ' < $p/cmdline); done").stdout
        return re.findall(r"/proc/(\d+) nginx: worker process *$", processes, re.M)

    def descriptors(self):
        """For each worker, how many descriptors of each kind it has"""
        result = []
        for worker in self.workers():
            links = docker("exec", "--privileged", self.name, "sh", "-c",
                           f"for f in /proc/{worker}/fd/*; do readlink $f; done").stdout.split("\n")
            links = [link for link in links if link and not link.startswith("/asan/")]
            result.append(collections.Counter(re.sub(r"[0-9a-f]{12}|[0-9]+", "N", link) for link in links))
        return result

class Setup:
    """A new peer and a new nginx"""
    count = 0

    def __init__(self, conf=None, mode="read", agent="waiting", image=None, wait=True, replies=False,
                 library=None):
        Setup.count += 1
        self.marks = 0
        self.folder = os.path.join(DIR, f"case{Setup.count}")
        os.mkdir(self.folder)
        os.chmod(self.folder, 0o755)
        self.peer = Peer(self.folder, mode)
        self.nginx = Nginx(self.folder, conf or configuration(), agent, image,
                           "replies.so" if replies else library)
        current.append(self)
        if wait:
            self.nginx.wait_for_agent()

    def settled(self):
        """The counters after everything until now, with one more request to know when that is"""
        self.marks += 1
        path = f"/settled/{self.marks}/"
        check(self.nginx.try_status(path) == 200, "there is no answer")
        done = self.peer.finished(path, 1)[0][-1]
        def later():
            messages = self.peer.messages()
            return any(m.kind == COUNTERS for m in messages[messages.index(done):])
        until(12, "the counters come after a request", later)
        return self.peer.right_counters(1)

    def remove(self):
        self.nginx.remove()
        self.peer.remove()

current = []

def event_id(headers):
    found = [content for name, content in headers if name.lower() == "x-event-id"]
    check(len(found) == 1, "the response has", len(found), "ids")
    return found[0]

def without_flags(session, *unwanted):
    check(not any(flags(session) & flag for flag in unwanted), "the flags are", flags(session))

# ---------------------------------------------------------------- cases

def without_directives_nothing_is_opened():
    conf = configuration(http="", location="waf_tag lab;")
    pull(PUBLISHED_IMAGE)
    found = []
    for image in (PUBLISHED_IMAGE, NGINX_IMAGE):
        setup = Setup(conf, image=image)
        time.sleep(6)
        found.append(setup.nginx.descriptors())
        check(not setup.peer.began() and not setup.peer.messages(), "there is a connection to the peer")
        setup.remove()
    check(found[0] and found[0] == found[1], "the descriptors are", found)

def a_get_is_start_headers_end_answer_done():
    setup = Setup()
    for i in range(3):
        status, _, _ = setup.nginx.request("GET", f"/a-get/{i}?x=%20y", headers=[("X-Test", "one two")])
        check(status == 200, "the status is", status)
    for i, session in enumerate(setup.peer.finished("/a-get/", 3)):
        check(kinds(session) == WITHOUT_BODY, "the kinds are", kinds(session))
        start, headers, _, answer, done = session
        check(start.session % 2 == 1, "the session is", start.session)
        expected = {"protocol": "HTTP/1.1", "method": "GET", "host": "a.example.com", "uri": f"/a-get/{i}%3Fx%3D%2520y",
                    "parsed_host": "a.example.com", "parsed_uri": f"/a-get/{i}", "tag": "lab", "listening_port": "80"}
        check(expected.items() <= start.fields.items(), "the start is", start.fields)
        check(headers.fields["last"] == "1" and ["X-Test", "one%20two"] in headers.headers, "the headers are", headers)
        check(answer.fields["verdict"] in FINAL and answer.fields["id"] == "", "the answer is", answer.fields)
        check(flags(session) == ANSWERED | INSPECTED and done.fields["status"] == "200", "done is", done.fields)
    counters = setup.settled()
    check(counters["written"] >= 3 and counters["dropped"] == counters["unobserved"] == 0, "the counters are", counters)

MAX_PIECE = 32 * 1024

def numbered(size):
    """A body that is different at each place"""
    return b"".join(b"%07d " % i for i in range(size // 8 + 1))[:size]

def pieces(session):
    return [int(message.fields["length"]) for message in session if message.kind == BODY]

def check_content(session, body):
    """The pieces are the body from its beginning, in order and each byte once. The rest of the body can be missing"""
    at = 0
    for message in session:
        if message.kind == BODY:
            length = int(message.fields["length"])
            check(length <= MAX_PIECE, "a piece has", length, "bytes")
            check(int(message.fields["crc"]) == zlib.crc32(body[at:at + length]), "another piece is expected at", at)
            at += length
    check(at <= len(body), "the pieces have", at, "bytes")

def check_body(session, size):
    """The order of the kinds, and the length of the body"""
    order = " ".join(kinds(session))
    check(re.fullmatch(f"0 (1 )+8001 ((2 )+8001 )+3 8001 8002", order), "the kinds are", order)
    parts = [message for message in session if message.kind == BODY]
    lengths = [int(part.fields["length"]) for part in parts]
    check(sum(lengths) == size, "the lengths are", lengths, "and not", size)
    check([part.fields["last"] for part in parts] == ["0"] * (len(parts) - 1) + ["1"], "the last piece is not marked")

def a_post_has_its_body():
    setup = Setup()
    for size in (0, 1, 16 * 1024, 1024 * 1024):
        path = f"/a-post/{size}"
        status, _, _ = setup.nginx.request("POST", path, b"a" * size, headers=[("Content-Type", "text/plain")], seconds=60)
        check(status == 200, "the status is", status)
        session, = setup.peer.finished(path, 1)
        if size == 0:
            check(kinds(session) == WITHOUT_BODY, "the kinds are", kinds(session))
        else:
            check_body(session, size)
        if size == 1:
            check(kinds(session).count(BODY) == 1, "the kinds are", kinds(session))
        check(verdicts(session)[-1] in FINAL, "the verdicts are", verdicts(session))
        without_flags(session, LOST, BLOCKED_RESPONSE, INTERNAL)

def check_blocked_body(session):
    """The order of the kinds follows from the message that the blocking answer comes after. Returns this message"""
    check(verdicts(session).count("2") == 1 and verdicts(session)[-1] == "2", "the verdicts are", verdicts(session))
    at = max(i for i, message in enumerate(session) if message.kind == ANSWER)
    order, rest = " ".join(kinds(session[:at + 1])), kinds(session[at + 1:])
    if session[at - 1].kind == END:
        place, after = "the end", [DONE]
        check(re.fullmatch("0 (1 )+8001 ((2 )+8001 )+3 8001", order), "the kinds are", kinds(session))
    else:
        is_last = session[at - 1].fields.get("last") == "1"
        place, after = ("the last piece", [END, DONE]) if is_last else ("an earlier piece", [DONE])
        check(re.fullmatch("0 (1 )+8001( (2 )+8001)+", order), "the kinds are", kinds(session))
    check(rest == after, "the kinds are", kinds(session))
    return place

def a_blocked_request_has_verdict_2_and_the_id_of_the_block_page():
    setup = Setup()
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    for name, method, path, body, order in (
        ("get", "GET", ATTACK, None, "0 1 3 8001 8002"),
        ("headers", "POST", ATTACK, b"a=1", "0 1 8001 8002"),
    ):
        path += f"&case={name}"
        status, headers, page = setup.nginx.request(method, path, body, headers=form if body else ())
        check(status == 406 and b"Own title" in page, name, "the status is", status)
        session, = setup.peer.finished(f"case%3D{name}", 1)
        check(" ".join(kinds(session)) == order, name, "the kinds are", kinds(session))
        check(verdicts(session)[-1] == "2" and ids(session)[-1] == event_id(headers), name, "the last answer is", session[-2])
        check(ids(session)[-1].encode() in page, name, "the page has another id")
        check(session[-1].fields["verdict"] == "2" and session[-1].fields["status"] == "406", "done is", session[-1].fields)
        without_flags(session, LOST, BLOCKED_RESPONSE, INTERNAL)
    # The agent chooses at which message it blocks, so there are several kinds of body
    sql = b"1'%20OR%201=1--"
    blocked = 0
    for name, kind, body in (
        ("form", form[0][1], b"id=" + sql),
        ("first", form[0][1], b"id=" + sql + b"&other=2"),
        ("json", "application/json", b'{"id": "1\' OR 1=1--", "other": 2}'),
        ("text", "text/plain", b"1' OR 1=1--"),
        ("untyped", "application/octet-stream", b"id=1' OR 1=1--"),
        ("large", form[0][1], b"id=" + sql + b"&other=" + b"a" * 100000),
    ):
        status, headers, page = setup.nginx.request("POST", f"/upload/{name}", body, headers=[("Content-Type", kind)])
        session, = setup.peer.finished(f"/upload/{name}", 1)
        check(status in (200, 406), name, "the status is", status)
        if status == 200:
            print(f"  the body {name} is not blocked")
            check_body(session, len(body))
            continue
        blocked += 1
        print(f"  the body {name} is blocked at", check_blocked_body(session))
        check(ids(session)[-1] == event_id(headers) and ids(session)[-1].encode() in page, name, "the page has another id")
        check(session[-1].fields["verdict"] == "2" and session[-1].fields["status"] == "406", "done is", session[-1].fields)
        without_flags(session, LOST, BLOCKED_RESPONSE, INTERNAL)
    check(blocked, "no body is blocked")

def only_the_blocked_request_has_an_id():
    setup = Setup()
    for host, blocked in (("a.example.com", 406), ("code.example.com", 403)):
        until(60, "the rule is there", lambda: setup.nginx.try_status(ATTACK, host) == blocked)
        found = []
        for i, path in enumerate((ATTACK, "/search?id=1", ATTACK)):
            mark = f"mark={host[:4]}{i}"
            status, headers, _ = setup.nginx.request("GET", f"{path}&{mark}", host=host)
            check(status == (200 if i == 1 else blocked), "the status is", status)
            session, = setup.peer.finished(mark.replace("=", "%3D"), 1)
            found += ids(session)
            if i != 1:
                check(verdicts(session) == ["2"] and found[-1] == event_id(headers), "the answer is", session[-2])
        first, normal, last = found
        check(first and last and first != last and normal == "", host, "the ids are", found)

def internal_redirect_gives_two_sessions():
    more = f"""
    location /redirected {{ {OBSERVED} proxy_pass http://127.0.0.1:81/absent; proxy_intercept_errors on; error_page 404 /other; }}
    location /other {{ {OBSERVED} {BEHIND} }}
    location /tried {{ {OBSERVED} try_files /missing @named; }}
    location @named {{ {OBSERVED} {BEHIND} }}
    """
    setup = Setup(configuration(more=more))
    status, _, body = setup.nginx.request("GET", "/redirected")
    check(status == 404 and body == b"ok GET /other\n", "the response is", status, body)
    first, second = setup.peer.finished("/redirected", 2)
    for session in first, second:
        check(kinds(session) == WITHOUT_BODY, "the kinds are", kinds(session))
    check(not flags(first) & INTERNAL and flags(second) & INTERNAL, "the flags are", flags(first), flags(second))
    status, _, body = setup.nginx.request("GET", "/tried")
    check(status == 200 and body == b"ok GET /tried\n", "the response is", status, body)
    time.sleep(1)
    sessions = setup.peer.sessions("/tried")
    print("  try_files gives", len(sessions), "session(s) with the flags", [flags(s) for s in sessions])
    check(sessions and all(kinds(session)[-1] == DONE for session in sessions), "the sessions are", sessions)
    setup.settled()

def a_request_without_an_agent_is_counted():
    setup = Setup(agent=None, wait=False)
    for i in range(10):
        check(setup.nginx.try_status(f"/no-agent/{i}") == 200, "there is no answer")
    counters = setup.peer.right_counters(12, lambda c: c["unsent"] + c["transparent"] >= 10)
    print(" ", counters)
    check(not setup.peer.sessions("/no-agent/"), "a session has messages")

def a_request_over_the_limit_is_counted():
    # The agent passes its settings to nginx in a file, which it writes when nginx has registered for the first time.
    # The limit is set there, for a second nginx
    Setup(agent="limited").remove()
    container, path = agent("limited").container.name, "/dev/shm/cp_nano_http_attachment_conf"
    print("  the agent wrote", docker("exec", container, "grep", "max_sessions_per_minute", path).stdout.strip())
    docker("exec", container, "sed", "-i", 's/\\("max_sessions_per_minute": *\\)[0-9]*/\\130/', path)
    docker("exec", container, "chmod", "a+r", path)
    # The requests until the agent answers count too, so there is one per second, and the limit is reached afterwards
    setup = Setup(agent="limited", wait=False)
    def registered():
        time.sleep(1)
        answered = setup.nginx.try_status("/early") == 200
        return answered and "successfully registered" in setup.nginx.read()
    until(120, "nginx has registered and the agent answers", registered)
    check("max sessions per minute: 30," in setup.nginx.read(), "nginx has another limit")
    for i in range(60):
        check(setup.nginx.try_status(f"/often/{i}") == 200, "there is no answer")
    counters = setup.peer.right_counters(12, lambda c: c["sessions"] >= 60 and c["unsent"] >= 30)
    sent = len(setup.peer.sessions("/often/"))
    print(" ", counters, sent, "of 60 sessions have messages")
    check(sent <= 30 and counters["unsent"] >= 30, "there is no limit")

def counters_arrive_after_a_full_ring():
    setup = Setup()
    before = setup.settled()
    setup.peer.signal("STOP")
    for i in range(300):
        check(setup.nginx.try_status(f"/full/{i}") == 200, "there is no answer")
    setup.peer.signal("CONT")
    counters = setup.peer.right_counters(10, lambda c: c["sessions"] == before["sessions"] + 300)
    check(counters["dropped"] > 0 and counters["unobserved"] == 0, "the counters are", counters)
    done = [m for m in setup.peer.messages() if m.kind == DONE]
    check(len(done) == counters["written"], len(done), "sessions are done, the counters are", counters)
    print(" ", counters)

def a_block_of_the_response_has_flag_8():
    setup = Setup()
    path = "/go?url=https://www.example.net/page"
    host = "redirect.example.com"
    until(60, "the response is blocked", lambda: setup.nginx.try_status(path, host) not in (0, 302))
    status, _, _ = setup.nginx.request("GET", path + "&last", host=host)
    session, = setup.peer.finished("last", 1)
    check(kinds(session) == WITHOUT_BODY and verdicts(session) == ["0"], "the session is", session)
    check(flags(session) & BLOCKED_RESPONSE and session[-1].fields["verdict"] == "2", "done is", session[-1].fields)
    check(session[-1].fields["status"] == str(status), "done is", session[-1].fields, "for", status)

def only_workers_connect():
    http = SOCKET + " proxy_cache_path /tmp/cache keys_zone=cache:1m;"
    setup = Setup(configuration(http=http, workers=2), agent=None, wait=False)
    until(20, "both workers connect", lambda: len(setup.peer.began()) >= 2)
    time.sleep(7)
    began = setup.peer.began()
    check(sorted(b[1:3] for b in began) == [(0, 2), (1, 2)], "the connections are", began)

def an_interrupted_call_keeps_the_connection():
    setup = Setup(library="interrupt.so")
    for i in range(10):
        check(setup.nginx.try_status(f"/interrupted/{i}") == 200, "there is no answer")
    setup.peer.finished("/interrupted/", 10)
    # The timer looks at the connection every 5 seconds
    time.sleep(11)
    setup.settled()
    check(len(setup.peer.began()) == 1, "the connections are", setup.peer.began())
    check("has ended" not in setup.nginx.read(), "a connection has ended")

def waf_observer_off_in_a_location():
    more = f"location /quiet {{ waf_observer off; {BEHIND} }} location /inherited {{ waf_tag lab; {BEHIND} }}"
    setup = Setup(configuration(server="waf_observer on;", location="waf_tag lab;", more=more))
    before = setup.settled()
    for i in range(10):
        check(setup.nginx.try_status(f"/quiet/{i}") == 200, "there is no answer")
    for i in range(3):
        check(setup.nginx.try_status(f"/inherited/{i}") == 200, "there is no answer")
    setup.peer.finished("/inherited/", 3)
    after = setup.settled()
    check(after["sessions"] == before["sessions"] + 3 + 1, "the counters are", before, after)
    check(not setup.peer.sessions("/quiet/"), "a session has messages")

def wrong_directives_are_refused():
    folder = os.path.join(DIR, "wrong")
    os.mkdir(folder)
    def test(conf):
        with open(os.path.join(folder, "nginx.conf"), "w") as file:
            file.write(conf)
        os.chmod(os.path.join(folder, "nginx.conf"), 0o644)
        return docker("run", "--rm", "--label", LABEL, "--memory", NGINX_MEMORY, "--tmpfs", "/tmp", "--entrypoint", "nginx",
                      *report_options(), "-v", f"{folder}/nginx.conf:/etc/nginx/nginx.conf:ro", NGINX_IMAGE, "-t", fails=True)
    path = lambda size: "waf_observer_socket /" + "a" * (size - 1) + ";"
    for name, conf, accepted in (
        ("107 bytes", configuration(http=path(107)), True),
        ("108 bytes", configuration(http=path(108)), False),
        ("a relative path", configuration(http="waf_observer_socket observer/socket;"), False),
        ("an empty path", configuration(http='waf_observer_socket "";'), False),
        ("a second socket", configuration(http=SOCKET + SOCKET), False),
        ("a socket in server", configuration(server=SOCKET), False),
        ("a value that is neither on nor off", configuration(location="waf_observer yes;"), False),
    ):
        result = test(conf)
        check((result.returncode == 0) == accepted, name, result.returncode, result.stderr)
        if not accepted:
            check("waf_observer" in result.stderr, name, result.stderr)

def mixed_requests():
    """500 artificial requests: method, path, body, host"""
    result = []
    for i in range(125):
        result.append(("GET", f"/plain/{i}?a={i}&b=two", None, "a.example.com"))
        kind = i % 5
        if kind == 0:
            result.append(("GET", ATTACK, None, "a.example.com"))
        elif kind == 1:
            result.append(("HEAD", ATTACK, None, "a.example.com"))
        elif kind == 2:
            result.append(("GET", ATTACK, None, "code.example.com"))
        elif kind == 3:
            result.append(("POST", "/form", b"id=1'%20OR%201=1--", "a.example.com"))
        else:
            result.append(("HEAD", f"/plain/{i}", None, "a.example.com"))
        result.append(("POST", f"/upload/{i}", b"text=" + b"a" * (i * 331), "a.example.com"))
        result.append((("GET", "/absent"), ("GET", "/failing"), ("DELETE", "/thing"), ("PUT", "/thing"))[i % 4] +
                      (None, "b.example.com"))
    return result

EVENT = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

def comparable(answer):
    """The answer without its date and with a fixed id"""
    status, headers, body = answer
    result = []
    event = None
    for name, content in headers:
        if name.lower() == "x-event-id":
            check(re.fullmatch(EVENT, content), "the id is", content)
            event, content = content, "id"
        result.append((name, "date" if name.lower() == "date" else content))
    found = re.search(rb"Incident Id: ([^<\s]*)", body)
    if found:
        check(found[1].decode() == event, "the ids are", found[1], event)
        body = body.replace(found[1], b"id")
    return status, result, body

expected_answers = []

def answers(nginx):
    result = []
    for method, path, body, host in mixed_requests():
        form = [("Content-Type", "application/x-www-form-urlencoded")] if body else ()
        result.append(comparable(nginx.request(method, path, body, host, form)))
    return result

SILENT_MODES = ("short-answer", "no-descriptor", "two-descriptors", "unsealed", "small", "huge-pages", "hole")
READING_MODES = ("read", "slow", "stop", "bad-position", "close", "hole-later")

def answers_do_not_change(mode):
    def ready(setup):
        for host, status in (("a.example.com", 406), ("code.example.com", 403)):
            until(60, "the rule is there", lambda: setup.nginx.try_status(ATTACK, host) == status)
    if not expected_answers:
        off = Setup(configuration(location="waf_observer off; waf_tag lab;"))
        ready(off)
        expected_answers.extend(answers(off.nginx))
        off.remove()
        statuses = collections.Counter(status for status, _, _ in expected_answers)
        print("  the statuses with off:", dict(statuses))
        check(len(expected_answers) == 500 and {200, 403, 404, 406, 503} <= set(statuses), "the requests are not a mix")
    setup = Setup(mode=mode)
    ready(setup)
    workers = setup.nginx.workers()
    for request, expected, found in zip(mixed_requests(), expected_answers, answers(setup.nginx)):
        check(expected == found, request[:2], "\nexpected", expected, "\nfound", found)
    check(workers and setup.nginx.workers() == workers, "the workers have changed")
    check(setup.peer.began(), "there was no connection")
    if mode in SILENT_MODES:
        until(10, "the module ends the connection", lambda: setup.peer.ended("the module"))
        check(not setup.peer.messages(), "there are messages")
    if mode == "bad-position":
        until(10, "the module ends the connection", lambda: setup.peer.ended("the module"))
        check(all(count <= 10 for count in collections.Counter(m.connection for m in setup.peer.messages()).values()),
              "there are more than 10 messages")
    if mode == "close":
        check(setup.peer.ended("the peer"), "the peer did not end the connection")
    if mode == "read":
        counters = setup.settled()
        check(counters["written"] >= 500 and counters["dropped"] == 0, "the counters are", counters)
    check(setup.peer.running(), "the peer has ended")

def send_many(nginx, count, threads=8):
    """Many requests on connections that stay open. Returns how many got 200"""
    answered = [0] * threads
    def send(number):
        connection = None
        request = b"GET /many HTTP/1.1\r\nHost: a.example.com\r\n\r\n"
        for _ in range(count // threads):
            for _ in range(2):  # nginx ends a connection after some requests
                try:
                    if connection is None:
                        connection = socket.create_connection(("127.0.0.1", nginx.port), 30)
                    connection.sendall(request)
                    data = b""
                    while not data.endswith(b"ok GET /many\n"):
                        part = connection.recv(65536)
                        if not part:
                            raise ConnectionError
                        data += part
                    answered[number] += data.startswith(b"HTTP/1.1 200")
                    if b"\r\nConnection: close" in data:
                        connection.close()
                        connection = None
                    break
                except ConnectionError:
                    connection.close()
                    connection = None
    running = [threading.Thread(target=send, args=(number,)) for number in range(threads)]
    for thread in running:
        thread.start()
    for thread in running:
        thread.join()
    return sum(answered)

def a_stopped_reader_does_not_block():
    setup = Setup(mode="stop")
    begin = time.monotonic()
    answered = send_many(setup.nginx, 20000)
    print(f"  20000 requests took {time.monotonic() - begin:.1f} s")
    check(answered == 20000, "only", answered, "requests were answered")
    check(not setup.peer.messages(), "the peer has read")
    # This one never reads, so another one shows the counters of the worker
    setup.peer.remove()
    setup.peer = Peer(setup.folder)
    counters = setup.peer.right_counters(30)
    print(" ", counters)
    check(counters["sessions"] >= 20000 and counters["dropped"] > 19000, "the counters are", counters)

def a_cancelled_thread_leaves_the_ring_usable():
    setup = Setup(agent="default")
    container = agent("default").container.name
    docker("pause", container)
    try:
        # Not more, or the module makes a pause
        for i in range(4):
            check(setup.nginx.try_status(f"/cancelled/{i}") == 200, "there is no answer")
        sessions = setup.peer.finished("/cancelled/", 4)
    finally:
        docker("unpause", container)
    print("  the sessions without an answer:", [" ".join(kinds(session)) for session in sessions])
    check(all(START in kinds(session) and not flags(session) & ANSWERED for session in sessions), "the sessions are", sessions)
    setup.nginx.wait_for_agent()
    for i in range(20):
        check(setup.nginx.try_status(f"/after/{i}") == 200, "there is no answer")
    sessions = setup.peer.finished("/after/", 20)
    check(all(kinds(session)[0] == START for session in sessions), "the sessions are", sessions)
    whole = [session for session in sessions if kinds(session) == WITHOUT_BODY and flags(session) & ANSWERED]
    check(len(whole) >= 10, "only", len(whole), "of 20 sessions are complete")
    check(setup.settled()["dropped"] == 0, "a session was dropped")
    check(setup.peer.running(), "a message was not valid")

def reload_and_kill():
    setup = Setup(agent="default")
    stop = threading.Event()
    failed = []
    def load():
        i = 0
        while not stop.is_set():
            i += 1
            if setup.nginx.try_status(f"/load/{i}") != 200:
                failed.append(i)
    threads = [threading.Thread(target=load) for _ in range(4)]
    for thread in threads:
        thread.start()
    try:
        old = {process for *_, process in setup.peer.began()}
        begin = time.monotonic()
        docker("exec", setup.nginx.name, "nginx", "-s", "reload")
        until(30, "the new worker connects", lambda: {process for *_, process in setup.peer.began()} - old)
        print(f"  a new connection after the reload: {time.monotonic() - begin:.1f} s")
        time.sleep(3)
        check(setup.peer.running(), "a message was not valid")
        setup.peer.remove()
        begin = time.monotonic()
        setup.peer = Peer(setup.folder)
        until(30, "the worker connects to the new peer", setup.peer.began)
        print(f"  a new connection after the new start of the peer: {time.monotonic() - begin:.1f} s")
        until(30, "messages arrive", lambda: setup.peer.sessions("/load/"))
    finally:
        stop.set()
        for thread in threads:
            thread.join()
    check(not failed, len(failed), "requests were not answered")
    setup.peer.right_counters(12)
    check(setup.peer.running(), "a message was not valid")

def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload

def parallel_http2(nginx, requests, seconds=60):
    """The requests at the same time on one connection: (path, body). Returns the streams that ended"""
    def field(name, content):
        return b"\0" + bytes([len(name)]) + name.encode() + bytes([len(content)]) + content.encode()
    data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
    for i, (path, body) in enumerate(requests):
        head = field(":method", "POST" if body else "GET") + field(":scheme", "http") + field(":path", path)
        data += frame(1, 4 if body else 5, 2 * i + 1, head + field(":authority", "a.example.com"))
    for start in range(0, max(len(body) for _, body in requests), 100):  # the bodies in turns
        for i, (_, body) in enumerate(requests):
            if start < len(body):
                data += frame(0, start + 100 >= len(body), 2 * i + 1, body[start:start + 100])
    ended, received = set(), b""
    with socket.create_connection(("127.0.0.1", nginx.port), seconds) as s:
        s.sendall(data)
        while len(ended) < len(requests):
            part = s.recv(65536)
            check(part, "the connection was closed")
            received += part
            while len(received) >= 9 and len(received) >= 9 + int.from_bytes(received[:3], "big"):
                size, kind, flag = int.from_bytes(received[:3], "big"), received[3], received[4]
                stream = int.from_bytes(received[5:9], "big")
                check(kind not in (3, 7), "a stream or the connection was refused")
                if kind in (0, 1) and flag & 1:
                    ended.add(stream)
                received = received[9 + size:]
    return len(ended)

def http2_and_slow_body():
    setup = Setup(configuration(server="http2 on;"))
    sizes = [0, 1, 99, 100, 101, 1000, 2500, 0, 40, 777]
    for turn in range(5):
        requests = [(f"/two/{turn}/{i}/", b"b" * size) for i, size in enumerate(sizes)]
        check(parallel_http2(setup.nginx, requests) == len(requests), "not all requests were answered")
    for turn in range(5):
        for i, size in enumerate(sizes):
            session, = setup.peer.finished(f"/two/{turn}/{i}/", 1)
            check(session[0].fields["protocol"] == "HTTP/2.0", "the start is", session[0].fields)
            if size == 0:
                check(kinds(session) == WITHOUT_BODY, "the kinds are", kinds(session))
            else:
                check_body(session, size)
    status, _, _ = setup.nginx.request("POST", "/slow", b"c" * 300, pieces=1, seconds=60)
    check(status == 200, "the status is", status)
    session, = setup.peer.finished("/slow", 1)
    check_body(session, 300)
    print("  300 bytes came in", kinds(session).count(BODY), "pieces")
    check(kinds(session).count(BODY) > 10, "the body did not come in pieces")

def upload_http2(nginx, path, body, seconds=60):
    """One request with a body that waits for the window of the stream. Returns how much of the body was sent"""
    def field(name, content):
        return b"\0" + bytes([len(name)]) + name.encode() + bytes([len(content)]) + content.encode()
    head = b"".join(field(*pair) for pair in (
        (":method", "POST"), (":scheme", "http"), (":path", path), (":authority", "a.example.com"),
        ("content-type", "text/plain")))
    window, at, received = 65535, 0, b""
    with socket.create_connection(("127.0.0.1", nginx.port), seconds) as s:
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(1, 4, 1, head))
        while True:
            while at < len(body) and window > 0:
                part = body[at:at + min(window, 16384)]
                at += len(part)
                window -= len(part)
                s.sendall(frame(0, at == len(body), 1, part))
            part = s.recv(65536)
            check(part, "the connection was closed")
            received += part
            while len(received) >= 9 and len(received) >= 9 + int.from_bytes(received[:3], "big"):
                size, kind, flag = int.from_bytes(received[:3], "big"), received[3], received[4]
                stream, payload = int.from_bytes(received[5:9], "big"), received[9:9 + size]
                check(kind not in (3, 7), "the stream or the connection was refused")
                if kind == 8 and stream == 1:
                    window += int.from_bytes(payload, "big")
                if kind == 4 and not flag & 1:
                    for i in range(0, size, 6):
                        name, content = struct.unpack(">HI", payload[i:i + 6])
                        window += content - 65535 if name == 4 else 0
                    s.sendall(frame(4, 1, 0))
                if kind in (0, 1) and flag & 1:
                    return at
                received = received[9 + size:]

TEXT = [("Content-Type", "text/plain")]
FORM = [("Content-Type", "application/x-www-form-urlencoded")]

def buffered(size, *more):
    """A location with this client_body_buffer_size"""
    return f"location /{size}/ {{ {OBSERVED} client_body_buffer_size {size}; {' '.join(more)} {BEHIND} }}"

def large_buffers_arrive_in_pieces():
    sizes = (32767, 32768, 32769, 65535, 65536, 65537, 70000, 131071, 131072, 131073, 1024 * 1024)
    more = "\n".join(buffered(size) for size in ("32k", "64k", "128k", "2m"))
    direct = f"location /direct/ {{ {OBSERVED} client_body_buffer_size 128k; proxy_request_buffering off; proxy_http_version 1.1; proxy_pass http://127.0.0.1:81/reader/; }}"
    setup = Setup(configuration(server="http2 on;", more=more + direct))
    for buffer in ("32k", "64k", "128k", "2m", "direct"):
        for size in sizes:
            path, body = f"/{buffer}/{size}/", numbered(size)
            status, _, _ = setup.nginx.request("POST", path + "one", body, headers=TEXT)
            check(status == 200, path, "the status is", status)
            check(upload_http2(setup.nginx, path + "two", body) == size, "the body was not read")
            for version in "one", "two":
                session, = setup.peer.finished(path + version, 1)
                check_body(session, size)
                check_content(session, body)
                without_flags(session, LOST)
            if size == sizes[-1]:
                print(f"  {buffer}: {size} bytes came in pieces of {dict(collections.Counter(pieces(session)))}")

def the_last_piece_is_examined():
    more = "\n".join(buffered(size) for size in ("32k", "128k", "2m"))
    setup = Setup(configuration(more=more))
    for buffer in "32k", "128k", "2m":
        for size in 1000, 70000, 140000:
            path = f"/{buffer}/{size}"
            body = b"other=" + b"a" * size + b"&id=1'%20OR%201=1--"
            status, _, _ = setup.nginx.request("POST", path, body, headers=FORM)
            session, = setup.peer.finished(path, 1)
            check(status == 406, path, "the status is", status, "for", pieces(session))
            check_blocked_body(session)
            check_content(session, body)

def an_answer_between_two_pieces_ends_the_examination():
    for name, verdict, expected in ("dropping", "2", (403, 406)), ("accepting", "1", (200,)):
        setup = Setup(configuration(more=buffered("2m")), agent=name)
        for size in BODY_LIMIT - 1, BODY_LIMIT, BODY_LIMIT + 100000, 1024 * 1024:
            path, body = f"/2m/{size}", numbered(size)
            status, _, _ = setup.nginx.request("POST", path, body, headers=TEXT)
            session, = setup.peer.finished(path, 1)
            check_content(session, body)
            if size < BODY_LIMIT:
                check(status == 200, path, "the status is", status)
                check_body(session, size)
                continue
            check(status in expected, path, "the status is", status, "for", kinds(session), verdicts(session))
            check(verdicts(session)[-1] == verdict, path, "the verdicts are", verdicts(session))
            sent = sum(pieces(session))
            check(BODY_LIMIT <= sent <= BODY_LIMIT + MAX_PIECE, path, "the pieces have", sent, "bytes")
            check((END in kinds(session)) == (sent == size), path, "the kinds are", kinds(session))
        check(setup.nginx.try_status("/after") == 200, "there is no answer")
        setup.remove()

def without_chunks(headers, body):
    """The body without its transfer encoding, as far as it is there"""
    if ("transfer-encoding", "chunked") not in [(name.lower(), content) for name, content in headers]:
        return body
    result = b""
    while re.match(rb"[0-9a-f]+\r\n", body):
        size, _, body = body.partition(b"\r\n")
        result += body[:int(size, 16)]
        body = body[int(size, 16) + 2:]
    return result

def large_response_buffers_arrive_in_pieces():
    host = "response.example.com"
    buffers = "proxy_buffers 4 128k; proxy_buffer_size 128k; proxy_busy_buffers_size 256k;"
    for name in "dropping", "accepting":
        small = f"location /files/small/ {{ {OBSERVED} proxy_buffers 64 4k; {BEHIND} }}"
        setup = Setup(configuration(location=f"{OBSERVED} {buffers}", more=small), agent=name)
        files = os.path.join(setup.folder, "files")
        for folder in files, os.path.join(files, "small"):
            os.mkdir(folder)
            os.chmod(folder, 0o755)
        until(60, "the rule is there", lambda: setup.nginx.try_status(ATTACK, host) == 406)
        for path, size in [(path, size) for path in ("", "small/") for size in (10000, 50000, 131072, 500000)]:
            path, body = f"/files/{path}{size}", numbered(size)
            with open(setup.folder + path, "wb") as file:
                file.write(body)
            os.chmod(file.name, 0o644)
            try:
                _, headers, found = setup.nginx.request("GET", path, host=host)
                found = without_chunks(headers, found)
            except Failure:
                found = b""  # nginx ends the connection of a response that is blocked this late
            session, = setup.peer.finished(path, 1)
            print(f"  {name} {path}: {len(found)} of {size} bytes, done is", session[-1].fields)
            # With small buffers, the first piece is below the limit of the agent
            if name == "dropping" and size > RESPONSE_LIMIT and not path.startswith("/files/small/"):
                check(flags(session) & BLOCKED_RESPONSE and found != body, "the response was not blocked")
            else:
                check(found == body, "the response has another body")
                without_flags(session, BLOCKED_RESPONSE)
        check(setup.nginx.try_status("/after") == 200, "there is no answer")
        setup.remove()

def in_chunks(nginx, path, chunks, headers, seconds=30):
    """A body with Transfer-Encoding: chunked that is sent at once. Returns the status"""
    data = f"POST {path} HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n"
    data += "".join(f"{name}: {content}\r\n" for name, content in headers)
    data = data.encode() + b"\r\n" + b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in chunks) + b"0\r\n\r\n"
    with socket.create_connection(("127.0.0.1", nginx.port), seconds) as s:
        s.sendall(data)
        answer = b""
        while b"\r\n\r\n" not in answer:
            part = s.recv(65536)
            check(part, "there is no answer to", path)
            answer += part
        return int(answer.split()[1])

def many_small_buffers_arrive_once():
    # nginx gives each chunk of more than 128 bytes a buffer of its own, and reads as many bytes of them at once as a
    # buffer for headers has
    size = 129
    setup = Setup(configuration(server="large_client_header_buffers 4 64k;", more=buffered("2m")))
    for place in "chunks", "2m":
        for count in 10, 90, 240, 1000:
            path, body = f"/{place}/{count}/", numbered(count * size)
            chunks = [body[i:i + size] for i in range(0, len(body), size)]
            status = in_chunks(setup.nginx, path, chunks, TEXT)
            check(status == 200, path, "the status is", status)
            session, = setup.peer.finished(path, 1)
            print(f"  {path}: {len(pieces(session))} pieces, {len(verdicts(session))} answers")
            check_content(session, body)
            check_body(session, len(body))
            if count >= 240:
                # The number is the place of the buffer in the chain, also after an answer
                numbers = [int(message.fields["number"]) for message in session if message.kind == BODY]
                check(max(numbers) > 110, path, "the numbers are", numbers)
        # The agent can answer before it has read all of them
        chunks = [b"id=1'%20OR%201=1--&other=" + b"a" * size] + [b"a" * size] * 1000
        path = f"/{place}/blocked/"
        status = in_chunks(setup.nginx, path, chunks, FORM)
        session, = setup.peer.finished(path, 1)
        check(status == 406, path, "the status is", status, "for", verdicts(session))
        check_content(session, b"".join(chunks))
        check(setup.nginx.try_status(f"/{place}/after") == 200, "there is no answer")

def a_run_of_buffers_leaves_half_of_the_queue():
    # With its own fields, a message with 4090 bytes needs two segments of the queue
    size = 4090
    setup = Setup(configuration(server="large_client_header_buffers 4 2m;", more=buffered("2m")))
    for count in 100, 1000:
        path, body = f"/2m/{count}/", numbered(count * size)
        status = in_chunks(setup.nginx, path, [body[i:i + size] for i in range(0, len(body), size)], TEXT)
        check(status == 200, path, "the status is", status)
        session, = setup.peer.finished(path, 1)
        print(f"  {path}: {len(pieces(session))} pieces, {len(verdicts(session))} answers")
        check_content(session, body)
        check_body(session, len(body))
        without_flags(session, WAITED)

def many_headers_arrive_in_packets():
    setup = Setup(configuration(http=SOCKET + " large_client_header_buffers 32 16k;"))
    for count, size in (5, 10), (25, 10), (25, 1000), (10, 9000):
        headers = [(f"X-Number-{i}", str(i % 10) * size) for i in range(count)]
        path = f"/headers/{count}/{size}"
        status, _, _ = setup.nginx.request("GET", path, headers=headers)
        check(status == 200, path, "the status is", status)
        session, = setup.peer.finished(path, 1)
        found = [tuple(header) for message in session if message.kind == HEADERS for header in message.headers]
        check([h for h in found if h[0].startswith("X-Number-")] == headers, path, "the headers are not the same")
        packets = [message for message in session if message.kind == HEADERS]
        check([p.fields["last"] for p in packets] == ["0"] * (len(packets) - 1) + ["1"], "the last packet is not marked")
        print(f"  {count} headers of {size} bytes: packets with {[len(p.headers) for p in packets]}")
        for packet in packets:
            check(len(packet.headers) <= 10, "a packet has", len(packet.headers), "headers")
            check(sum(len(n) + len(v) + 4 for n, v in packet.headers) + 8 <= MAX_PIECE, "a packet is too large")

def a_location_without_a_tag():
    setup = Setup(configuration(location="waf_observer on;"))
    for i in range(5):
        check(setup.nginx.try_status(f"/untagged/{i}") == 200, "there is no answer")
    for session in setup.peer.finished("/untagged/", 5):
        check(kinds(session) == WITHOUT_BODY, "the kinds are", kinds(session))
        check(session[0].fields["tag"] == "", "the tag is", session[0].fields["tag"])

ROUNDS = int(os.environ.get("ROUNDS", "3"))
BLOCKED_FORM = b"id=1'%20OR%201=1--&other=" + b"a" * 3000

def exchange(nginx, head, parts, pause=0.2, expect=False, ends=False, seconds=30):
    """One request over HTTP/1.1 whose body comes in parts after the headers. Returns everything that nginx sends.
    With ends, the client says after the body that it sends nothing more"""
    data = b""
    with socket.create_connection(("127.0.0.1", nginx.port), seconds) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(head)
        if expect:
            while not data.endswith(b"\r\n\r\n"):
                part = s.recv(65536)
                check(part, "there is no answer to the headers")
                data += part
            check(data == b"HTTP/1.1 100 Continue\r\n\r\n", "the first answer is", data)
            data = b""
        time.sleep(pause)
        try:
            for i, part in enumerate(parts):
                # The end of the connection goes into the same packet as the last part
                s.sendall(part, socket.MSG_MORE if ends and i + 1 == len(parts) else 0)
                if i + 1 < len(parts):
                    time.sleep(0.002)
            if ends:
                s.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # nginx can answer before it has the whole body
        while True:
            part = s.recv(65536)
            if not part:
                return data
            data += part

def split_answer(data):
    head, _, content = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    check(lines[0], "there is no answer")
    return int(lines[0].split()[1]), [tuple(line.split(": ", 1)) for line in lines[1:]], content

def post_head(path, host, *more, length=len(BLOCKED_FORM)):
    fields = [f"Host: {host}", "Content-Type: application/x-www-form-urlencoded", *more]
    if length is not None:
        fields.append(f"Content-Length: {length}")
    return "\r\n".join([f"POST {path} HTTP/1.1", *fields, "", ""]).encode()

def in_parts(body, size):
    return [body[i:i + size] for i in range(0, len(body), size)]

def late_http2(nginx, path, parts, host="a.example.com", pause=0.2, seconds=30):
    """A request whose body comes later, and then a GET on the same connection. Returns the headers and the content"""
    def field(name, content):
        return b"\0" + bytes([len(name)]) + name.encode() + bytes([len(content)]) + content.encode()
    head = b"".join(field(*pair) for pair in (
        (":method", "POST"), (":scheme", "http"), (":path", path), (":authority", host),
        ("content-type", "application/x-www-form-urlencoded")))
    get = b"".join(field(*pair) for pair in (
        (":method", "GET"), (":scheme", "http"), (":path", path + "next"), (":authority", host)))
    received, headers, content, ended = b"", {1: b"", 3: b""}, {1: b"", 3: b""}, set()
    with socket.create_connection(("127.0.0.1", nginx.port), seconds) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(1, 4, 1, head))
        time.sleep(pause)
        for i, part in enumerate(parts):
            s.sendall(frame(0, i + 1 == len(parts), 1, part))
            time.sleep(0.002 if len(parts) > 1 else 0)
        while 3 not in ended:
            part = s.recv(65536)
            check(part, "the connection was closed")
            received += part
            while len(received) >= 9 and len(received) >= 9 + int.from_bytes(received[:3], "big"):
                size, kind, flag = int.from_bytes(received[:3], "big"), received[3], received[4]
                stream, payload = int.from_bytes(received[5:9], "big"), received[9:9 + size]
                received = received[9 + size:]
                check(kind != 7, "the connection was refused")
                # After its answer, nginx can tell that it does not need the rest of the body
                check(kind != 3 or stream in ended, "the stream was refused", payload)
                if kind == 1:
                    headers[stream] += payload
                if kind == 0:
                    content[stream] += payload
                    if payload and not flag & 1:
                        s.sendall(b"".join(frame(8, 0, number, size.to_bytes(4, "big")) for number in (0, stream)))
                if kind in (0, 1) and flag & 1:
                    ended.add(stream)
                    if stream == 1:
                        s.sendall(frame(1, 5, 3, get))
    check(re.fullmatch(rb"ok GET .*next\n", content[3]), "the next answer is", content[3])
    return headers[1], content[1]

def late_body_configuration(more="", server=""):
    return configuration(server=f"http2 on; {server}", more=f"""
    location /direct/ {{ {OBSERVED} proxy_request_buffering off; proxy_http_version 1.1; proxy_pass http://127.0.0.1:81/reader/; }}
    location /mirrored/ {{ {OBSERVED} mirror /mirror; {BEHIND} }}
    location = /mirror {{ internal; {BEHIND} }}
    location /asking/ {{ {OBSERVED} auth_request /asked; {BEHIND} }}
    location = /asked {{ internal; {OBSERVED} {BEHIND} }}
    {more}
    """)

LATE_PLACES = "/", "/direct/", "/mirrored/", "/asking/"

def a_blocked_body_that_comes_later():
    setup = Setup(late_body_configuration(more="error_page 403 406 /other;"))
    nginx = setup.nginx
    for host, status in ("a.example.com", 406), ("code.example.com", 403):
        until(60, "the rule is there", lambda: nginx.try_status(ATTACK, host) == status)
    workers = nginx.workers()
    chunk = lambda part: b"%x\r\n%s\r\n" % (len(part), part)
    kinds_of_body = {
        "later": lambda path, host: exchange(nginx, post_head(path, host), [BLOCKED_FORM]),
        "last": lambda path, host: exchange(nginx, post_head(path, host), [BLOCKED_FORM], ends=True),
        "in pieces": lambda path, host: exchange(nginx, post_head(path, host), in_parts(BLOCKED_FORM, 100), 0.02),
        "after 100": lambda path, host: exchange(
            nginx, post_head(path, host, "Expect: 100-continue"), [BLOCKED_FORM], 0.02, expect=True),
        "chunked": lambda path, host: exchange(
            nginx, post_head(path, host, "Transfer-Encoding: chunked", length=None),
            [chunk(part) for part in in_parts(BLOCKED_FORM, 500)] + [b"0\r\n\r\n"], 0.02, ends=True),
    }
    for place in LATE_PLACES:
        for host, status in ("a.example.com", 406), ("code.example.com", 403):
            path = f"{place}late/{host[0]}/"
            expected = comparable(split_answer(exchange(nginx, post_head(path, host) + BLOCKED_FORM, [], 0)))
            check(expected[0] == status, path, "the status is", expected[0])
            check(("Connection", "close") in expected[1], path, "the headers are", expected[1])
            for name, send in kinds_of_body.items():
                for _ in range(ROUNDS):
                    found = comparable(split_answer(send(path, host)))
                    if name in ("last", "chunked") and expected[2].startswith(found[2]):
                        # nginx can stop to send when the client sends nothing more
                        found = *found[:2], expected[2]
                    check(found == expected, path, name, "the answer is", *found[:2], len(found[2]), "bytes and not",
                          *expected[:2], len(expected[2]), "bytes")
            for size in len(BLOCKED_FORM), 100:
                for _ in range(ROUNDS):
                    headers, content = late_http2(nginx, path, in_parts(BLOCKED_FORM, size), host)
                    check(str(status).encode() in headers, path, "the headers are", headers)
                    content = re.sub(rb"(Incident Id: )[^<\s]*", rb"\1id", content)
                    check(content == expected[2], path, "over HTTP/2 the content is", content)
            for session in setup.peer.finished(path, 1 + 5 * ROUNDS + 4 * ROUNDS):
                if session[0].fields["method"] == "GET":
                    continue
                check_blocked_body(session)
                check(session[-1].fields["verdict"] == "2" and session[-1].fields["status"] == str(status),
                      path, "done is", session[-1].fields)
    # The client goes away
    for i in range(ROUNDS):
        for body in BLOCKED_FORM, BLOCKED_FORM[:-10], b"a=1":
            for place in LATE_PLACES:
                with socket.create_connection(("127.0.0.1", nginx.port), 30) as s:
                    s.sendall(post_head(f"{place}gone/", "a.example.com"))
                    time.sleep(0.02)
                    s.sendall(body)
    check(nginx.try_status("/after") == 200, "there is no answer")
    check(workers and nginx.workers() == workers, "the workers have changed")

REPLY_ID = "00000000-0000-4000-8000-000000000001"

def a_redirect_for_a_body_that_comes_later():
    more = """
    location /replies/moved-direct/ { waf_observer on; proxy_request_buffering off; proxy_http_version 1.1;
      proxy_pass http://127.0.0.1:81/reader/; }
    location /replies/moved-asking/ { waf_observer on; auth_request /asked; proxy_pass http://127.0.0.1:81/; }
    """
    setup = Setup(late_body_configuration(more), replies=True)
    nginx, host = setup.nginx, "a.example.com"
    workers = nginx.workers()
    body = b"a=1&other=" + b"a" * 600
    def send(method, path, parts, pause, length, after):
        """Parts of a request, and what comes after its answer. Returns the headers and the rest of the connection"""
        with socket.create_connection(("127.0.0.1", nginx.port), 30) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            parts = [post_head(path, host, length=length).replace(b"POST", method.encode(), 1), *parts]
            for part in [b"".join(parts)] if pause == 0 else parts:
                s.sendall(part)
                time.sleep(pause)
            data = b""
            while b"\r\n\r\n" not in data:
                part = s.recv(65536)
                check(part, path, "there is no answer")
                data += part
            size = int(re.search(rb"(?i)content-length: (\d+)", data)[1])
            while method != "HEAD" and len(data.partition(b"\r\n\r\n")[2]) < size:
                data += s.recv(65536)
            status, headers, _ = split_answer(data)
            check(status == 307, path, "the status is", status)
            check(("Location", "https://www.example.com/moved") in headers, path, "the headers are", headers)
            check(event_id(headers) == REPLY_ID, path, "the headers are", headers)
            try:
                s.sendall(after)
                return headers, b"".join(iter(lambda: s.recv(65536), b""))
            except (BrokenPipeError, ConnectionResetError):
                return headers, b""
    for place in "/replies/moved/", "/replies/moved-direct/", "/replies/moved-asking/":
        for method in "POST", "HEAD":
            for pause in [0] + [0.05] * ROUNDS:
                path = f"{place}{pause}/{method}/"
                after = f"GET {path}next HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                headers, data = send(method, path, [body], pause, len(body), after)
                check(("Connection", "keep-alive") in headers, path, "the headers are", headers)
                # After an answer with a body the connection ends
                if method == "HEAD" and pause == 0:
                    check(data.endswith(b"next\n"), path, "the next answer is", data)
                else:
                    check(data == b"" or method == "HEAD" and data.endswith(b"next\n"),
                          path, "there is another answer", data)
                # The next answer is the one to the next request
                rest = after.replace(b"next", b"rest/next") + b"a" * 70000
                _, data = send(method, path, [body], pause, len(body + rest), rest)
                check(data == b"", path, "there is another answer", data)
    check(not setup.peer.sessions("/rest/next"), "there is a session with another path")
    check(workers and nginx.workers() == workers, "the workers have changed")

def an_answer_of_its_own():
    setup = Setup(late_body_configuration(), replies=True)
    nginx = setup.nginx
    workers = nginx.workers()
    for name in "custom-headers", "custom-body", "custom-end":
        for pause in [0] + [0.05] * ROUNDS:
            for parts in [BLOCKED_FORM.replace(b"1=1", b"one")], [b"a=1&", b"b=2&", b"c=3"]:
                length = sum(map(len, parts))
                path = f"/replies/{name}/{pause}/{length}"
                head = post_head(path, "a.example.com", "Connection: close", length=length)
                data = exchange(nginx, head, parts, pause)
                status, headers, content = split_answer(data)
                check(status == 418 and ("X-Own", "yes") in headers and content == b"own answer\n", path, "the answer is", data)
    check(workers and nginx.workers() == workers, "the workers have changed")

def a_verdict_that_comes_later():
    setup = Setup(agent="patient", replies=True)
    nginx, host = setup.nginx, "response.example.com"  # the agent only examines the responses of this one
    until(60, "the rule is there", lambda: nginx.try_status(ATTACK, host) == 406)
    workers = nginx.workers()
    for name in "later-request", "later", "later-end":
        path = f"/replies/{name}/"
        status, headers, content = nginx.request("POST", path, b"a=1", host, FORM)
        content = without_chunks(headers, content)
        check(status == 200 and content == f"ok POST {path}\n".encode(), path, "the answer is", status, content)
        session, = setup.peer.finished(path, 1)
        without_flags(session, LOST, BLOCKED_RESPONSE, INTERNAL)
    for name in "later-blocked", "later-end-blocked":
        path = f"/replies/{name}/"
        try:
            status, headers, content = nginx.request("GET", path, host=host)
            content = without_chunks(headers, content)
        except Failure:
            content = b""  # nginx ends the connection of a response that is blocked this late
        check(b"ok GET" not in content, path, "the answer is", content)
        session, = setup.peer.finished(path, 1)
        check(flags(session) & BLOCKED_RESPONSE and session[-1].fields["verdict"] == "2",
              path, "done is", session[-1].fields)
    check(workers and nginx.workers() == workers, "the workers have changed")

def check_blocked_response(nginx, path, host):
    """nginx can end the connection without an answer. The content is so long that nginx sends it at once"""
    path += "a" * 3000
    data = exchange(nginx, f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(), [], 0)
    check(b"ok GET" not in data, path[:40], "the answer is", data[:300])

def a_verdict_after_a_question_that_was_not_sent():
    setup = Setup(agent="patient", replies=True)
    nginx, host = setup.nginx, "response.example.com"
    until(60, "the rule is there", lambda: nginx.try_status(ATTACK, host) == 406)
    workers = nginx.workers()
    for path, status in ("/replies/later-request-blocked/", 406), ("/replies/later-refused-request-blocked/", 406), \
            ("/replies/later-refused-request/", 200):
        found, headers, content = nginx.request("POST", path, b"a=1", host, FORM)
        content = without_chunks(headers, content)
        check(found == status and (b"ok POST" in content) == (status == 200), path, "the answer is", found, content)
    check_blocked_response(nginx, "/replies/later-refused-blocked/", host)
    check(workers and nginx.workers() == workers, "the workers have changed")

def a_blocking_verdict_counts_without_the_end():
    # The content of a file is one buffer, which is also the last one
    file = "location /replies/blocked-response { waf_observer on; root /observer; try_files /page =404; }"
    setup = Setup(configuration(more=file), agent="patient", replies=True)
    with open(os.path.join(setup.folder, "page"), "w") as page:
        page.write("ok GET\n" * 500)
    nginx, host = setup.nginx, "response.example.com"
    until(60, "the rule is there", lambda: nginx.try_status(ATTACK, host) == 406)
    workers = nginx.workers()
    for name in "blocked", "blocked-refused", "blocked-slow":
        path = f"/replies/{name}/"
        status, headers, content = nginx.request("POST", path, b"a=1", host, FORM)
        check(status == 406 and event_id(headers) == REPLY_ID, path, "the answer is", status, content)
    for name in "blocked-response", "blocked-response-refused", "blocked-response-slow":
        check_blocked_response(nginx, f"/replies/{name}/", host)
    check(workers and nginx.workers() == workers, "the workers have changed")

def without_an_answer_to_the_end_the_fail_mode_counts():
    for name, expected in ("patient", 200), ("closed", 403):
        setup = Setup(agent=name, replies=True)
        path = "/replies/end-lost/"
        for pause in 0, 0.2:
            status, _, _ = split_answer(exchange(
                setup.nginx, post_head(path, "a.example.com", "Connection: close", length=3), [b"a=1"], pause, seconds=10))
            check(status == expected, name, "the status is", status)
        setup.remove()

def a_change_goes_into_its_buffer():
    # The server behind keeps the bodies in files
    size, count = 129, 400
    setup = Setup(configuration(http=SOCKET + f""" large_client_header_buffers 4 64k; server {{
      listen 127.0.0.1:82;
      cp-nano-nginx-attachment off;
      client_body_in_file_only on;
      client_body_temp_path /tmp/bodies;
      location / {{ {BEHIND} }}
    }}""", more=f"location /replies/ {{ {OBSERVED} client_body_buffer_size 2m; proxy_pass http://127.0.0.1:82; }}"),
        replies=True)
    body = numbered(count * size)
    for number in 0, 1, 255, 256, 300, 390:
        path = f"/replies/change-{number}/"
        docker("exec", setup.nginx.name, "sh", "-c", "rm -f /tmp/bodies/*")
        status = in_chunks(setup.nginx, path, in_parts(body, size), TEXT)
        check(status == 200, path, "the status is", status)
        session, = setup.peer.finished(path, 1)
        check_content(session, body)
        found = docker("exec", setup.nginx.name, "sh", "-c", "cat /tmp/bodies/*").stdout
        # nginx can give one chunk two buffers. The server behind gets as many bytes as nginx has read
        lengths = pieces(session)
        check(all(length <= size for length in lengths), path, "the lengths are", lengths)
        place = sum(lengths[:number])
        expected = (body[:place] + b"[here]" + body[place:])[:len(body)].decode()
        check(found == expected, path, "the change is at", found.find("[here]"), "and not at", place)

def an_answer_after_the_time_limit():
    setup = Setup(agent="closed")
    nginx, container = setup.nginx, agent("closed").container.name
    # The agent only gives a final verdict about the first part of one of the bodies
    for place, first, rest, expected in ("blocked", BLOCKED_FORM, b"", 406), ("open", b"a=1", b"&b=2", 403):
        path = f"/slow/{place}"
        with socket.create_connection(("127.0.0.1", nginx.port), 30) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(post_head(path, "a.example.com", "Connection: close", length=len(first + rest)))
            until(20, "the headers are examined", lambda: setup.peer.sessions(path) and
                  setup.peer.sessions(path)[0][-1].kind == ANSWER)
            docker("pause", container)
            try:
                s.sendall(first)
                until(20, "the body arrives", lambda: setup.peer.sessions(path)[0][-1].kind == BODY)
                time.sleep(TIME_LIMIT + 1)
            finally:
                docker("unpause", container)
            if rest:
                until(20, "the answer comes", lambda: setup.peer.sessions(path)[0][-1].kind in (ANSWER, DONE))
                s.sendall(rest)
            status = split_answer(b"".join(iter(lambda: s.recv(65536), b"")))[0]
        check(status == expected, path, "the status is", status)
        session, = setup.peer.finished(path, 1)
        waited = max(int(message.fields["wait_us"]) for message in session if message.kind == ANSWER)
        check(waited > TIME_LIMIT * 1000000, path, "the module waited", waited, "us")

def a_long_header_value():
    # Everything under this size is examined, and the fail mode answers the rest at once
    fits = 65000
    for name, rest in ("default", 200), ("waiting", 200), ("closed", 403):
        setup = Setup(configuration(http=SOCKET + " large_client_header_buffers 8 200k;"), agent=name)
        nginx = setup.nginx
        for i, (size, whole) in enumerate(((fits, True), (65535, False), (65536, False), (70000, False), (150000, False))):
            for place in "value", "name", "address":
                path = f"/long/{place}/{i}/"
                headers = {"value": [("X-Long", "b" * size)], "name": [("b" * size, "one")], "address": []}[place]
                target = path + "?a=" + "b" * (size // 2 if whole else size) if place == "address" else path
                begin = time.monotonic()
                status, _, _ = nginx.request("GET", target, headers=headers, seconds=20)
                check(time.monotonic() - begin < 10, path, "the answer took", time.monotonic() - begin, "s")
                check(status == (200 if whole else rest), name, path, "the status is", status)
                if whole or place != "address":
                    session, = setup.peer.finished(path, 1)
                    if name == "default" and whole:
                        continue  # the agent can take longer than the module waits
                    check(bool(flags(session) & LOST) != whole, name, path, "done is", session[-1].fields)
                    check((END in kinds(session)) == whole, name, path, "the kinds are", kinds(session))
                else:
                    check(not setup.peer.sessions(path), name, path, "there are messages")
            check(nginx.try_status(ATTACK) == 406, "the examination does not go on")
        setup.remove()

CASES = [
    without_directives_nothing_is_opened, a_get_is_start_headers_end_answer_done, a_post_has_its_body,
    a_blocked_request_has_verdict_2_and_the_id_of_the_block_page, only_the_blocked_request_has_an_id,
    internal_redirect_gives_two_sessions, a_request_without_an_agent_is_counted,
    a_request_over_the_limit_is_counted,
    counters_arrive_after_a_full_ring, a_block_of_the_response_has_flag_8, only_workers_connect,
    an_interrupted_call_keeps_the_connection,
    waf_observer_off_in_a_location, wrong_directives_are_refused, answers_do_not_change,
    a_stopped_reader_does_not_block, a_cancelled_thread_leaves_the_ring_usable, reload_and_kill, http2_and_slow_body,
    large_buffers_arrive_in_pieces, the_last_piece_is_examined, an_answer_between_two_pieces_ends_the_examination,
    large_response_buffers_arrive_in_pieces, many_small_buffers_arrive_once,
    a_run_of_buffers_leaves_half_of_the_queue, many_headers_arrive_in_packets, a_location_without_a_tag,
    a_blocked_body_that_comes_later, a_redirect_for_a_body_that_comes_later, an_answer_of_its_own,
    a_verdict_that_comes_later, a_change_goes_into_its_buffer, an_answer_after_the_time_limit, a_long_header_value,
    a_verdict_after_a_question_that_was_not_sent, a_blocking_verdict_counts_without_the_end,
    without_an_answer_to_the_end_the_fail_mode_counts,
]
runs = []
for case in CASES:
    if case is answers_do_not_change:
        runs += [(f"{case.__name__}:{mode}", case, (mode,)) for mode in READING_MODES + SILENT_MODES]
    else:
        runs.append((case.__name__, case, ()))
unknown = [name for name in WANTED if not any(name in (run[0], run[1].__name__) for run in runs)]
if unknown:
    sys.exit(f"there is no case {unknown}")

def show_logs(setup):
    for title, text in (("nginx", setup.nginx.read()), ("peer, connections", setup.peer.read()),
                        ("peer, messages", setup.peer.read("out"))):
        print(f"  --- {title}")
        print("\n".join("  " + line[:400] for line in text.split("\n")[-25:]))

failures = []
for name, function, arguments in runs:
    if WANTED and name not in WANTED and function.__name__ not in WANTED:
        continue
    print(f"=== {name}", flush=True)
    begin = time.monotonic()
    try:
        function(*arguments)
        for setup in current:
            check(setup.nginx.running() or setup.nginx.process.returncode == 137, "nginx has ended")
        print(f"ok    {name} ({time.monotonic() - begin:.0f} s)", flush=True)
    except Exception as failure:
        failures.append(name)
        print(f"WRONG {name}: {type(failure).__name__}: {str(failure)[:3000]}", flush=True)
        for setup in current:
            show_logs(setup)
        if isinstance(failure, Failure) and "the agent starts" in str(failure):
            for path in sorted(os.listdir(DIR)):
                if "-agent." in path:
                    with open(os.path.join(DIR, path), errors="replace") as file:
                        print("\n".join(file.read().split("\n")[-40:]))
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
                reports += "ERROR: AddressSanitizer" in report or \
                    "ERROR: LeakSanitizer" in report and "observer" in report
    print(f"AddressSanitizer: {reports} reports; the folder is {ASAN_DIR}")
    if reports:
        failures.append("AddressSanitizer")

print("failed: " + ", ".join(failures) if failures else "all cases are right")
sys.exit(bool(failures))
EOF2
python3 -Iu "$dir/driver.py" "$dir" "$label" "$@"
