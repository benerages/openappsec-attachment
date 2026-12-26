Task 7: copy requests from the nginx module into the ring. Repository openappsec-attachment, branch ob/07-module, pull request against `observer`.
Files, all below attachments/nginx/ngx_module/ if no other folder is named:
- new: ngx_cp_observer.{c,h}; tests/observer/{peer.c,run.sh,Dockerfile.asan}
- changed: CMakeLists.txt, ngx_cp_io.c, ngx_cp_hooks.{c,h}, ngx_cp_thread.c, ngx_http_cp_attachment_module.{c,h}; .github/workflows/image.yml; README.md, only the part "This fork"
Task 5 is finished: ngx_cp_observer_ring.{c,h} and tests/observer/ring_test.c are on `observer`. Use the ring as it is. Task 4 runs at the same time in another repository.

What it is for: beside the C++ agent there will be `oas-agent`, a program in Rust that judges copies of the same requests. The module gives it these copies and the answers of the C++ agent, through a ring in shared memory. `oas-agent` decides nothing. nginx never waits for it, and every answer to a client is the same with and without it.

# Interface

```c
typedef struct {            /* in ngx_http_cp_session_data, as `observer`; zero means off */
    uint32_t connection;    /* number of the connection at the start, 0: not observed */
    unsigned observed:1; unsigned started:1; unsigned lost:1; unsigned answered:1; unsigned ended:1;
    unsigned waited:1; unsigned response:1; unsigned internal:1; unsigned blocked:1;
} ngx_cp_observer_session;
void ngx_cp_observer_init_worker(ngx_cycle_t *cycle, ngx_str_t *socket_path);   /* starts the timer, never fails nginx */
void ngx_cp_observer_fini_worker(void);
void ngx_cp_observer_begin(ngx_http_request_t *request, ngx_http_cp_session_data *session);
void ngx_cp_observer_enter(ngx_http_cp_session_data *session);
void ngx_cp_observer_send(uint32_t session_id, char **fragments, const uint16_t *sizes, uint8_t count);
void ngx_cp_observer_waited(uint32_t session_id);               /* sending to C++ did not work at once */
/* uuid_len is 0 unless verdict is TRAFFIC_VERDICT_DROP */
void ngx_cp_observer_answer(uint32_t session_id, ServiceVerdict verdict, uint32_t wait_us, const char *uuid, size_t uuid_len);
void ngx_cp_observer_transparent(ngx_http_request_t *request);  /* counts, if the location is observed and inspected */
```

From task 5: `observer_ring_init`, `observer_ring_write`, `observer_hello`, `observer_check_answer`, `ObserverCounters`, `observer_answer_record`, `observer_done_record`, `observer_counters_record`, `OBSERVER_BYTES` = 2,101,330, `OBSERVER_SEGMENTS` = 512, `OBSERVER_MAX_RECORD` = 65,532. `ngx_cp_observer_send` gets `char **fragments`, and C needs a cast there: `observer_ring_write(&ring, (const char *const *)fragments, sizes, count)`.

Directives:
- `waf_observer_socket PATH;` only in `http`, no default. An absolute path of at most 107 bytes. Anything else, and a second one, is an error of the configuration. With `NGINX_ASYNC_SUPPORTED` the directive is an error too. No image is built with that, so check this branch by reading.
- `waf_observer on|off;` in `http`, `server` and `location`, default `off`, inherited as usual.

The places where the existing code calls the new one, and no others:

| File | Place | Call |
|---|---|---|
| ngx_cp_hooks.c | `ngx_http_cp_req_header_handler_sync`, after the check of the asynchronous mode and before `init_thread_ctx` | `ngx_cp_observer_begin` |
| ngx_cp_hooks.c | the same function, in the branch of `is_in_transparent_mode()` | `ngx_cp_observer_transparent` |
| ngx_cp_thread.c | first line of `ngx_cp_run_in_thread_timeout` | `ngx_cp_observer_enter(ctx->session_data_p)`, with `ctx` from `arg` |
| ngx_cp_io.c | `ngx_http_cp_send_data_to_service`, before `return NGX_OK` after the message was sent | `ngx_cp_observer_send` |
| ngx_cp_io.c | the same function, in the loop before `ngx_http_cp_wait_for_service` | `ngx_cp_observer_waited` |
| ngx_cp_io.c | `ngx_http_cp_reply_receiver` becomes a wrapper around `reply_receiver_inner`, which has the code of today | `ngx_cp_observer_answer` |
| ngx_http_cp_attachment_module.c | `init_worker` and `fini_worker` | `ngx_cp_observer_init_worker`, `ngx_cp_observer_fini_worker` |
| ngx_http_cp_attachment_module.c | commands, `create_conf`, `merge_conf` | the directives |

Look at every caller of `ngx_cp_run_in_thread_timeout`: `enter` needs a context with a session, or NULL.

# Formats

All numbers are little endian. The ring and the records are in ngx_cp_observer_ring.{c,h}.

Every message begins with kind `u16` and session `u32`. The kinds 0 to 3 are the bytes that the module sends to the C++ agent, unchanged:

| Kind | After the first 6 bytes |
|---|---|
| 0 start | protocol, method, host, listening address (each a length `u16` and the text), listening port `u16`, URI, client address, client port `u16`, parsed host, parsed URI, tag |
| 1 headers | 1 for the last packet `u8`, number of the first header `u8`, up to 10 headers: length `u16`, name, length `u16`, value |
| 2 body | 1 for the last piece `u8`, number of the piece `u8`, data |
| 3 end | nothing. The C++ agent has got the whole request |

| Kind | Name | From offset 6 on |
|---|---|---|
| `0x8001` | answer | verdict `u16`, waiting time in microseconds `u32`, time in nanoseconds of `CLOCK_MONOTONIC` `u64`, length of the id `u8`, id |
| `0x8002` | done | flags `u8`, verdict `u16`, HTTP status `u16` |
| `0x8003` | counters, with session 0 | `sessions`, `written`, `unobserved`, `dropped`, `unsent`, `transparent`, each `u64` |

Verdicts: 0 inspect, 1 accept, 2 drop, 6 delayed, 8 custom response. 2 and 8 block.

| Flag in done | Name | Meaning |
|---|---|---|
| 1 | answered | there was at least one answer |
| 2 | lost | a message of this session did not fit into the ring |
| 4 | inspected | message 3 was sent to the C++ agent: the bit `ended` |
| 8 | blocked_response | the examination of the response blocked, and not the one of the request |
| 16 | internal | a further pass after an internal redirect: `request->internal` at the start |
| 32 | waited | the module had to wait before it could send something to the C++ agent |

Counters: they belong to the worker, begin with 0 at its start and only go up, also over several connections. `sessions` counts at `begin`. At its end, each session adds 1 to exactly one of four, the first that is true:
1. `unsent`: nothing of it was sent to the C++ agent (`started` = 0)
2. `unobserved`: there was no connection to `oas-agent` when it began, or that connection is gone
3. `written`: its done message is in the ring
4. `dropped`: its done message did not fit

So `sessions = unsent + unobserved + written + dropped + open sessions`. `transparent` counts requests in observed and inspected locations for which the module does not ask the C++ agent at the time. They have no session.

The handshake, on a Unix stream socket: the module sends the 24 bytes of `observer_hello`. The other side sends 16 bytes and, with status 0, exactly one descriptor (`SCM_RIGHTS`). It is a memfd with the seals `F_SEAL_SHRINK`, `F_SEAL_GROW` and `F_SEAL_SEAL`, of size + 1 = 2,101,331 bytes, with a new ring in it. After that, only the module sends: 4 bytes with the number of the session after each answer and each done message. They mean "look into the ring". Their value is not used. The connection ends when one side closes it.

Expected kinds per session, in hexadecimal, with the verdict in brackets if it is not 0:

| Request | Kinds |
|---|---|
| without a body, also with `Content-Length: 0` | `0 1 3 8001 8002` |
| with a body in one part | `0 1 8001 2 8001 3 8001 8002` |
| with a body, blocked after the headers | `0 1 8001(2) 8002` |
| blocked with the last piece of the body | `0 1 8001 2 8001(2) 3 8002` |

A final verdict can also be 1 in place of 0. Every further part of the body adds `2 8001`, and one part can have several 2. The numbers of sessions are odd.

# Rules

Sessions:
- `begin` returns at once if there is no socket path or `waf_observer` is off. Otherwise it adds a cleanup to `request->pool`, then counts the session, sets `observed` and `internal`, and takes the number of the connection. The cleanup needs the session and the request, so its data is a small struct with both pointers: `ngx_pool_cleanup_add(pool, sizeof(…))`. If that gives NULL, the request is not observed and not counted.
- The cleanup writes the done message, adds to one counter and forgets the pointer that `enter` keeps. `request->pool` is NULL at that time, so it does not use it. The status is `err_status` if it is set, else `headers_out.status`. Without `started` it writes no message.
- After an internal redirect there are two sessions in one pool. Their done messages come when the pool ends, so the one of the second session can come first.
- `enter` keeps the pointer of the session and its number. `send`, `waited` and `answer` use the pointer only if the number is the same.
- `ngx_cp_observer_transparent` runs before the module looks whether the location is switched off, so it looks itself: `waf_observer` on and `is_ngx_cp_attachment_disabled` false.

Messages:
- `send` reads the kind with a `memcpy` of 2 bytes from `fragments[0]`. It copies 0 to 3, sets `started` at 0 and `ended` at 3. At 4 to 8 it only sets `response`. It ignores 9 and 10. `started` means that message 0 went to the C++ agent, also without a connection to `oas-agent`.
- A message that is full or too large sets `lost`. From then on, the session writes only its done message. `OBSERVER_BROKEN` closes the connection.
- The wrapper of the reply looks at `*expected_replies` before it calls the inner function. It reports an answer if some were expected, the result is not `NGX_ERROR`, and the kind is `REQUEST_END`, `REQUEST_BODY` or `REQUEST_DELAYED_VERDICT`, the last one only while `response` is 0. The waiting time is the one of the inner function, `at_ns` is `CLOCK_MONOTONIC` right after it.
- The step for the headers always names `REQUEST_END`. So the kind there does not show that the end of the request was sent. Only message 3 shows it.
- The id is in one buffer per worker and stays there. So the wrapper reads `get_web_response_uuid()` and `get_web_response_uuid_size()` only for verdict 2, right after the inner function. Otherwise the length is 0.
- `blocked` is 1 if the last verdict about the request was 2 or 8. Flag 8 is set if `response` is 1, `blocked` is 0 and the verdict of the session is 2 or 8.
- Wake the other side after each answer and each done message: `send(fd, &id, 4, MSG_DONTWAIT | MSG_NOSIGNAL)`. Ignore `EAGAIN`. Any other error, and fewer than 4 bytes, closes this connection only.

Threads:
- `send`, `waited` and `answer` run in a thread of the module, and the worker waits for this thread. So only one thread at a time uses the observer, and no lock is needed. They never touch a timer or the memory pools of nginx. To end a connection they only unmap, close and mark it.
- The module can end a thread at a system call or at an output. So there is neither between the first and the last store into the ring, and all flags and counters are complete before the other side is woken or the connection closed. The state must be right at each of these points: mark a connection as closed before `munmap` and `close`.
- No `write_dbg` in the path of a message. The connection may write one line when it stands and one when it ends, with the reason, and never per attempt.

Connection:
- `init_worker` is also called in the helper processes of the cache. Do nothing unless `ngx_process` is `NGX_PROCESS_WORKER` or `NGX_PROCESS_SINGLE`. The path comes from `ngx_http_cycle_get_module_main_conf`, which gives NULL without an `http` block. `ngx_get_conf` is only for core modules.
- Only the timer of the worker connects. The event has `cancelable = 1` and its data is made like the existing `dumb_connection`. The first attempt is at once. Order: `socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC)`, `connect`, the greeting in one `send`. Then look for the answer 50 ms, 200 ms, 1 s and 5 s after the greeting, with `recvmsg(MSG_DONTWAIT | MSG_CMSG_CLOEXEC)`. If there is none, close. After an attempt that failed, the next one is 5 s later, for as long as the worker lives. When a connection that stood has ended, also in a thread, the timer connects again at its next run, which is at most 5 s away; if the timer itself sees the end, it connects at once.
- `init_worker` sets the number of workers, so call `ngx_cp_observer_init_worker` at its end. Greeting: `ngx_worker`, `get_saved_num_of_workers()`, `getpid()`, `geteuid()`, `getegid()`.
- Check all of this: 16 bytes in one piece, the answer has status 0, exactly one descriptor and no `MSG_CTRUNC`, `F_GET_SEALS` has all three seals, `st_size` >= 2,101,330, `fstatfs` gives `TMPFS_MAGIC`, `st_blocks * 512` >= `st_size`. Then `mmap`, close the descriptor, `observer_ring_init`. If anything is different, close everything that came, also further descriptors.
- While the connection stands, the timer runs every 5 s. It writes the counters if one has changed since they were last written, and looks with `recv(MSG_DONTWAIT)` whether the other side has closed: 0 bytes, any byte and any error but `EAGAIN` close the connection. The counters are also written right after connecting and in `fini_worker`. If they do not fit, the next attempt is 5 s later.
- A new connection has a new number, never 0. Sessions of an older one never write into the new ring.
- Do not use the functions of the connection to the C++ agent (`initIpc`, `disconnect_communication`, its counters of errors).

Aim at no more than 450 lines in ngx_cp_observer.c.

# Steps

Step 1, tests/observer/peer.c: the other side, a small program with the functions of task 5 and a reader of its own. `peer MODE SOCKET`. run.sh builds it static. Its socket is in a folder that both containers mount, and has mode 0666, because the workers run as another user. It takes any number of connections, does the handshake and writes one line to stdout for each message, at once: number of the connection, session, kind in hexadecimal, then the fields as `name=value`. Texts have every byte outside of letters, digits and `-._/:` as `%XX`. Of a body it writes only the length and whether it is the last piece. It ends with exit code 1 if a message is not valid.

| Mode | What it does |
|---|---|
| `read` | reads everything |
| `slow` | 100 ms per message |
| `stop` | never reads |
| `bad-position` | stores `read_pos` = 65,535 after 10 messages |
| `close` | closes after every 50 messages |
| `short-answer` | sends 8 of the 16 bytes |
| `no-descriptor`, `two-descriptors` | as the name says |
| `unsealed` | a memfd without seals |
| `small` | one page smaller, with seals |
| `huge-pages` | made with `MFD_HUGETLB`, its size a multiple of a huge page, not mapped by the peer |
| `hole` | a hole in the memfd before it is sent |
| `hole-later` | a hole after it was sent. Expected is only that the workers go on |

Expected: from `short-answer` to `hole` the module closes the connection, writes nothing, and nginx answers as always.

Step 2, tests/observer/run.sh AGENT_IMAGE NGINX_IMAGE. Every case has a new nginx and a new peer. Cases that do not stop the agent can share one. The script names each case, prints the logs of a case that fails, and removes its containers at the end.

Setup:
- Agent: `ghcr.io/benerages/openappsec-agent:1.1.38-8`, command `/cp-nano-agent --standalone`, with `autoPolicyLoad=true` and `registered_server=NGINX`. .github/scripts/block-page-test.sh shows a policy and how to wait for it. It needs two services in the same Docker network: `storage`, which is `ghcr.io/benerages/openappsec-smartsync-shared-files:1.1.38-3` with `--user root --tmpfs /db`, and `smartsync`, which is `ghcr.io/benerages/openappsec-smartsync:1.1.38-4` with `SHARED_STORAGE_HOST=storage`. The agent gets `SHARED_STORAGE_HOST=storage`, `LEARNING_HOST=smartsync` and `TUNING_HOST=storage`. All of these images can be pulled without a login.
- Agent and nginx share the whole /dev/shm: one volume of type tmpfs, mounted at /dev/shm in both.
- For exact sequences the agent and the module use the mode in which the module waits for each verdict. Mount this as a single file at /etc/cp/conf/cp-nano-http-transaction-handler-conf.json of the agent, before it starts:

```json
{"Logging": {"Fog Log URI": [{"value": "/api/v1/agents/events/bulk"}], "Log file name": [{"value": "/var/log/nano_agent/cp-nano-http-transaction-handler.log"}], "NanoService": [{"value": "Linux nano agent HTTP Transaction Handler service"}]}, "connection": {"Nano service API Port Range start": [{"value": 12000}], "Nano service API Port Range end": [{"value": 13000}]}, "message": {"Connection timeout": [{"value": 10000000}]}, "HTTP manager": {"Container mode": [{"value": true}], "NGINX inspection mode": [{"value": 1}], "NGINX request processing timeout msec": [{"value": 60000}]}}
```

- Give every request of the client a time limit of its own (`curl --max-time`).
- Requests go through `proxy_pass` to a second `server` block with `cp-nano-nginx-attachment off;`. A location with only `return` does not reach the module.
- `client_body_buffer_size 32k;` and `client_max_body_size 5m;`. The observed locations have `waf_tag lab;`, and the peer output is checked for this tag.
- A request that is blocked: `/search?id=1'%20OR%201=1--`, as in block-page-test.sh.

| Test | Expected |
|---|---|
| without_directives_nothing_is_opened | the workers have the same number of entries of each kind (socket, file, eventfd and so on) in /proc/PID/fd as with the image `ghcr.io/benerages/openappsec-nginx:latest`, and the peer sees no connection |
| a_get_is_start_headers_end_answer_done | `0 1 3 8001 8002`, the session is odd, method, URI, host and tag are those of the request |
| a_post_has_its_body | bodies of 0 B, 1 B, 16 KiB and 1 MiB: the sum of the lengths is what was sent. 0 B is like no body |
| a_blocked_request_has_verdict_2_and_the_id_of_the_block_page | the id is the one in `X-Event-ID` |
| only_the_blocked_request_has_an_id | a blocked request, then a normal one in the same worker, then a blocked one: the first and the last have an id, two different ones, and the normal one has none. The same with `custom-response` of block-page-test.sh, which has verdict 2 too |
| internal_redirect_gives_two_sessions | the server behind answers 404 with `proxy_intercept_errors on; error_page 404 /other;`, and `try_files /missing @named;`. The body of the response shows the redirect. For `error_page`: two sessions, one done message each, the second session with flag 16. Say in the pull request how many `try_files` gives |
| a_request_that_is_not_sent_is_counted | without the agent, in the pause after errors, and with a limit of sessions: `unsent` or `transparent` goes up, and the sum of the four counters is `sessions` |
| counters_arrive_after_a_full_ring | the peer pauses (SIGSTOP) until the ring is full, then goes on (SIGCONT): after 10 s at most the counters are right, without new requests |
| a_block_of_the_response_has_flag_8 | a response that the agent blocks |
| only_workers_connect | with `proxy_cache_path` and 2 workers: 2 connections |
| waf_observer_off_in_a_location | no message from there, and `sessions` does not count it |
| wrong_directives_are_refused | `nginx -t` fails for a relative path, one of 108 bytes, a second `waf_observer_socket`, and one in `server`. 107 bytes are accepted |
| answers_do_not_change | 500 requests, those of block-page-test.sh and an artificial mix: status, headers and body are the same as with `off`, for each mode of the peer. Before the comparison, only `Date` and the event id (`X-Event-ID`, `Incident Id`) are replaced. Their form is checked on its own, and both places of a response have the same id |
| a_stopped_reader_does_not_block | mode `stop`, 20,000 requests: all are answered, and the counters have the sessions that are missing. Print the time, without a limit in the test |
| a_cancelled_thread_leaves_the_ring_usable | the default mode, without the file above, and the agent paused with `docker pause`: done without flag 1. After `docker unpause`, all further messages are whole |
| reload_and_kill | `nginx -s reload`, and a new start of the peer, both under load: a new connection. It normally takes up to 6 s; the test waits 30 s and prints the time |
| http2_and_slow_body | parallel requests with HTTP/2, and a body in pieces of 1 byte: every session has the right order of kinds, and its body the right length |

Two cases may need some trying: a response that is blocked (`open-redirect: prevent` below `web-attacks`, `protections`, and a server that redirects to a URL from a parameter), and the limit of sessions (`"Max Sessions Per Minute"` below `"HTTP manager"`). No setting of the policy leads to verdict 8, so there is no case for it: check that branch by reading. If you cannot cause one of the two, leave the case out and say so in the pull request.

Step 3: see them fail, then implement. First the directives and the connection, then the messages, then the counters. Push after each part, so that the runs on GitHub show it.
Step 4: the workflow. All new jobs have the `if` of the rules and `contents: read`.
- `observer`, on ubuntu-latest, 60 minutes at most: build docker/nginx/Dockerfile, run run.sh. If it takes longer, split the cases over a matrix.
- `observer-arm`, on ubuntu-24.04-arm: build the same Dockerfile, `nginx -t` with both directives, and the connection to the peer stands. There is no C++ agent for arm64, so there are no whole requests. If the module does not build there, say so in the pull request, with the message of the compiler, and leave this job out.
- `observer-asan`: build tests/observer/Dockerfile.asan and run `nginx -t`, no more.
- The job `image` with its two tests stays as it is and must be green.
Step 5: Dockerfile.asan builds nginx and the module with `-fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer`, on the Debian image of nginx, because the gcc of Alpine has no library for it. `ASAN_OPTIONS=halt_on_error=0:log_path=/asan/report`. run.sh accepts this image as NGINX_IMAGE. With this image, run.sh counts the reports in `/asan` that name a variable, a function or a file of the observer, and fails if there are any. It prints the number and keeps the folder. The full run is not part of this task: the lead makes it on another machine.
Step 6: README.md, "This fork": two or three sentences about the two directives. They give copies of the requests to a new agent that runs beside this one, change no answer, and are off by default.

Needed by: tasks 15 to 18 (image, laboratory, measurements).
Not part of the task: `oas-agent`, copies of responses, the C++ agent, the publishing of images.
One commit: "Copy requests to an observer that decides nothing". If you pushed several while you worked, leave them: do not force a push.
The pull request says: the lines of ngx_cp_observer.c; each changed place in the existing files with its lines; the result of each case of run.sh, and which ones are left out; the times of `a_stopped_reader_does_not_block` and `reload_and_kill`; the result on arm64; that the lead makes the run with AddressSanitizer.
