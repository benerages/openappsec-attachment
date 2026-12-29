> **Unofficial fork.** This is a fork of [openappsec/attachment](https://github.com/openappsec/attachment), maintained for use with [openappsec-ui](https://github.com/benerages/openappsec-ui) and local management. It is not affiliated with or supported by Check Point. Please report problems with this fork here, not upstream.

## This fork

`docker build --pull -f docker/nginx/Dockerfile -t openappsec-nginx .` builds the official nginx image (Alpine, x64) with this module and Brotli, for the newest stable nginx.

Images are on `ghcr.io/benerages/openappsec-nginx`: `latest` is the newest stable nginx. Every six hours a workflow checks whether the official nginx image has changed or the newest version of this fork is missing, and then builds, tests and publishes anew. To get such updates, pull the image regularly.

The modules are in `/usr/lib/nginx/modules/`; load them at the top of `nginx.conf`:

```nginx
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
load_module /usr/lib/nginx/modules/ngx_http_brotli_filter_module.so;
load_module /usr/lib/nginx/modules/ngx_http_brotli_static_module.so;
```

Two directives give copies of the requests, and the answers of the agent to them, to a new agent that runs beside this one: `waf_observer_socket PATH;` in `http` names its socket, and `waf_observer on;` in `http`, `server` or `location` chooses the requests. The new agent changes no answer to a client, and nginx does not wait for it. Both directives are off by default.

In a location with `waf_engine rust;`, the new agent decides about the requests, and the agent of open-appsec does not get them. A location without the directive works as before.

```nginx
waf_agent_socket /run/oas/agent.sock;   # http: the socket of the new agent
waf_agent_timeout 3s;                   # http: its time for each step, 100ms to 60s, default 3s
waf_engine rust;                        # http, server, location: cpp or rust, default cpp
waf_agent_down pass;                    # http, server, location: pass or block, default pass
```

`waf_agent_down` counts if there is no verdict because the agent is not there or does not answer in time. With `pass` the request goes to the server without a verdict, with `block` the client gets 503. A request whose URI or whose header is over about 60,000 bytes is always answered with 414 or 431. `cp-nano-nginx-attachment off;` switches both agents off. `nginx -t` and each start warn if `waf_engine rust;` stands in such a location itself, and name the location and the line. There is no warning if the location inherits `waf_engine rust;`, so it can be in `http`, with `off` in some of the locations.

If no location uses the agent of open-appsec, the module does nothing for it: there is no registration, no thread, no timer and no line in the log, and the agent does not have to be there. A location uses it if it has neither `waf_engine rust;` nor `cp-nano-nginx-attachment off;`, of its own or inherited. A reload changes this in either direction.

A request that no location takes has the directives of its `server`. If the agent of open-appsec is meant for it, and no location uses that agent, the module starts for it with the first such request. A `server` that only has `return`, also inside an `if`, never gets there. With `waf_engine rust;` in `http`, all of this goes to the new agent.

Of the body of a request, the module sends 4 KiB at first, and then as much as the agent has room for. The rest stays where nginx has it. So many uploads at the same time wait for each other in nginx, and none of them needs a place in the memory of the agent before its turn. An older agent does not say how much room it has, and gets each body at once.

A client that closes the connection, or only its sending side, ends its request while the request waits for the first verdict, as it does in nginx while a server works on the request. In a location with `proxy_ignore_client_abort on;`, or the same of FastCGI, uwsgi or SCGI, and in one with files, the request goes on.

The body goes to the agent while it arrives. nginx passes it on as it is configured:

- With `proxy_request_buffering on`, nginx collects the body as always, and connects to the server after the verdict.
- With `proxy_request_buffering off`, the bytes that the agent has examined go to the server at once. The end of the body stays in nginx until the verdict, and with a `Content-Length` also the last 1024 bytes, so the server gets a complete request only after it. Up to about 16 MiB that are not examined yet wait in memory for each request, and of them at most 256 KiB that have found no room in the ring to the agent. This memory goes back as soon as the server has the bytes. The agent counts them for all requests together, and answers a request that is over its limit.

An upload can be of any size. After an early verdict that lets a request pass, the rest of the body does not go to the agent any more. Of a WebSocket, only the request that opens it is examined.

Changes to upstream:

- `docker/nginx/Dockerfile` and `.github/`: build, a test with a real attack, and the image.
- `attachments/nginx/ngx_module/ngx_cp_hooks.c`: the agent gets the host name of HTTP/3 requests, so events show it and exceptions for a host match. The attack test checks this.
- `attachments/nginx/ngx_module/ngx_cp_custom_response.c`, `ngx_cp_hooks.c`: when the agent rejects the response of the server by its headers, as with `open-redirect`, the client gets the response of the policy, and nginx ends the request itself.
- `attachments/nginx/ngx_module/ngx_cp_utils.c`, `ngx_cp_custom_response.c`: the block page is built in the memory of its request, and a blocked `HEAD` request gets no body.
- `attachments/nginx/ngx_module/ngx_cp_io.c`: the buffers of a body go to the agent in pieces of at most 32 KiB, and headers in packets of at most 32 KiB. A larger header goes in a packet of its own.
- `attachments/nginx/ngx_module/ngx_cp_hooks.c`, `ngx_cp_hook_threads.c`, `ngx_cp_custom_response.c`: when the agent blocks a request during its body, nginx finalizes the request itself, and the client gets the same response as for a verdict before the body.
- `attachments/nginx/ngx_module/tests/module/`: tests of the module with the agent, `run.sh`, also with a build with AddressSanitizer.
- `attachments/nginx/ngx_module/ngx_cp_initializer.c`: messages from the time before the worker processes start go to the error output, not to the standard input, and only from the level "info" on. Before, `nginx -t` could hang if its input was a pipe.
- `attachments/nginx/ngx_module/ngx_cp_observer.c`, `ngx_cp_observer_ring.c`: the copies for the new agent.
- `attachments/nginx/ngx_module/ngx_cp_decider*.c`: the requests that the new agent decides about, and the page of a blocked request. nginx waits for the verdict with events. The tests are in `tests/decider/`, `run.sh` needs only the nginx image.
- `attachments/nginx/ngx_module/ngx_http_cp_attachment_module.c`: the registration, the keep alive signal and the asynchronous mode start only if a location, or a request to a `server` itself, uses the agent of open-appsec.
- `attachments/nginx/ngx_module/nginx_version_configuration.sh`: checks the certificate when it downloads nginx, and can use a source that is already there (`NGINX_SOURCE_DIR`).

---

<div align=center>
<img src="https://i2-s3-ui-static-content-prod-10.s3.eu-west-1.amazonaws.com/elpis/tree-no-bg-256.png" width="100" height="100"> 
<h1>openappsec/attachment</h1>
</div>

## About

open-appsec is a machine learning security engine that preemptively and automatically prevents threats against Web Application & APIs.

<strong>open-appsec Attachments</strong> connect between processes that provide HTTP data and the <strong>open-appsec Agent</strong> security logic.

An attachment gets HTTP data (URL, Header, Body, Response) from a hosting process and delivers it to an open-appsec process known as HTTP Transaction handler.

To deal with potential issues where the HTTP Transaction handler process is not responding, the Attachment implements a retry mechanism and configurable fail-open/fail-close mechanism.

This repository will host Attachments for different platforms. The first one is the open-appsec attachment for NGINX, implemented as a standard NGINX dynamically loadable module (plugin).


## open-appsec NGINX attachment compilation instructions
*We provide an example for compilation instructions on Alpine, the attachment can be complied on other environments that match the environment hosting nginx, yet compilation instructions could need adjustment*

The attachment can be compiled to support an existing nginx server or an nginx/ingress-nginxdocker.

Your compilation environment must contain git, docker, cmake, and g++.

Before compiling, ensure the latest development versions of the following libraries:

* PCRE
* libxml2
* zlib
* OpenSSL
* Geoip
* Python3

```bash
 apk update
 apk add pcre-dev libxml2-dev zlib-dev openssl-dev geoip-dev linux-headers python3
```

### Compiling the attachment code for an existing NGINX server

On your existing nginx server:
1. Run command to extract nginx compilation flags to a file

```bash
 nginx -V &> /tmp/nginx.ver
```
On your compilation environment:
1. Clone this repository
2. Copy the file created on your nginx server (the previous section) to your compilation environment to the path /tmp/nginx.ver
3. Run Configuration script
4. Run CMake command
5. Run make command
6. Run make package command
7. install

```bash
 git clone https://github.com/openappsec/attachment.git
 cd attachment
 ./attachments/nginx/ngx_module/nginx_version_configuration.sh --conf /tmp/nginx.ver build_out
 cmake -DCMAKE_INSTALL_PREFIX=build_out .
 make install
 make package 
```

#### NGINX plugin-associated libraries
The NGINX plugin uses these libraries: shmem_ipc, compression_utils, and nginx_attachment_util.
They can be found under the `lib` directory in the `<output path>` given to the CMake.

#### Deploying the attachment on an existing NGINX server

1. Copy the associated libraries to /usr/lib on your existing nginx server
2. Copy the nginx attachment file lib/libngx_module.so to the following path on your existing nginx server: /usr/lib/nginx/modules/
3. Load the attachment on your nginx by adding the following command to the main nginx.conf file: 
   `load_module /usr/lib/nginx/modules/libngx_module.so;`
4. Restart your nginx server.
   
Later on, you can push the image to your registry and use it as needed.

For deployment on docker you can deploy it using the same docker command you used before with a regular nginx container, just make sure to add the parameter `--ipc=host`. 


## License    

open-appsec/attachment is open source and available under the Apache 2.0 license.
