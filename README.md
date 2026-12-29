<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/null-variable/proxelo/main/docs/images/banner-dark.jpg">
  <img alt="Proxelo" src="https://raw.githubusercontent.com/null-variable/proxelo/main/docs/images/banner-light.jpg">
</picture>

# proxelo-proxy

[![All Contributors](https://img.shields.io/github/all-contributors/null-variable/proxelo-proxy?color=ee8449&style=flat-square)](#contributors)

The data plane of Proxelo: the process that accepts client connections and
serves traffic. It is written in Rust and is configured only by snapshots
pushed from the control plane ([`proxelo`](https://github.com/null-variable/proxelo)).

The wire format between the two lives in
[`proxelo-api`](https://github.com/null-variable/proxelo-api).
How the control plane, the snapshot and the proxy fit together is described
in [proxelo's architecture overview](https://github.com/null-variable/proxelo/blob/main/docs/architecture.md).

## Status

Early development. `proxelo-proxy run` receives snapshots from the control
plane and serves them; `proxelo-proxy serve` serves a single snapshot file.
Both serve HTTP/1.1, and HTTP/2 and TLS on TLS listeners:

- Sites by nginx `server_name` order: exact name, longest `*.name` or
  `.name`, longest `name.*`, first PCRE2 regex, then the default site.
- Routes by nginx `location` order: `=`, then the longest prefix (`^~` stops
  here), then the first `~`/`~*` PCRE2 regex, then that longest prefix.
  Regexes run with JIT and a match limit; a match that hits it answers 500.
- Nested routes (locations inside a prefix location), searched like nginx.
- nginx `rewrite` (site and route level, `last`/`break`/`redirect`/
  `permanent`, captures `$1`..`$9`), `return`, `error_page` (internal
  redirect, named route or redirect, once per request) and `try_files`, with
  nginx variables such as `$uri`, `$args`, `$host` and `$arg_name`.
- Route conditions after the path match: methods, headers, query arguments
  and a CEL expression (standard library and network extension); routes with
  the same path are tried in order, then the one without conditions.
- `proxelo-proxy sim`: the dry-load helper the control plane uses to validate
  snapshots and simulate requests with this engine (same parser, site lookup
  and phases; proxying reports the upstream instead of connecting).
- Static files (`root`, `index`) with byte ranges (single, multipart,
  `If-Range`, 416 as nginx), directory listings (`autoindex` in HTML, JSON,
  JSONP or XML), `random_index`, WebDAV (`dav_methods` PUT, DELETE, MKCOL,
  COPY, MOVE), `flv` seeking, and reverse proxying with smooth weighted
  round robin, least_conn, ip_hash, hash and hash consistent (the same
  targets as nginx), random and random two; backup and down targets,
  `max_conns` with a request queue, slow start, sticky sessions by cookie or
  route, targets re-resolved through DNS or sent by the control plane's
  discovery (Docker, Kubernetes, Consul) without a new snapshot; passive health (`max_fails`,
  `fail_timeout`) and active HTTP or TCP health checks; `proxy_next_upstream`
  retries on errors, timeouts and listed statuses, per-route timeouts and
  keepalive upstream connections with an idle timeout, a request limit and
  a maximum age.
- Access phase per route in nginx order: request rate limits (leaky bucket
  with burst, delay and nodelay, as `limit_req`) and requests in progress
  per key (`limit_conn`), zones kept across swaps; allow/deny by address;
  basic auth with htpasswd hashes (bcrypt, `$apr1$`, `$1$`, `$5$`, `$6$`,
  `{SHA}`, `{SSHA}`); forward auth to an upstream as `auth_request`;
  `real_ip` per site from trusted proxies, and `limit_rate` with
  `limit_rate_after` on responses.
- JWT as nginx `auth_jwt`: HMAC, RSA (PKCS#1 and PSS), ECDSA and EdDSA
  signatures against inline or fetched JSON Web Key Sets (refetched on an
  unknown `kid`), `exp`/`nbf` with leeway, issuer and audience, and the
  `$jwt_claim_<name>` and `$jwt_header_<name>` variables.
- OpenID Connect sign-in (authorization code flow with PKCE, provider
  discovery, ID token verification) with a signed session cookie, logout,
  and the `$oidc_sub` and `$oidc_email` variables.
- proxy-wasm (ABI 0.2) filters on wasmtime, such as the Coraza WAF:
  request headers and buffered body, response headers, local responses
  and properties. Modules are sent by hash, checked and stored under the
  data directory with their compiled code; started instances are pooled
  and carried across snapshots. Memory and per-callback time limits, no
  file system or network, and fail open or closed per filter.
- TLS with OpenSSL 3: protocol versions, ciphers, groups, session cache and
  tickets, DH parameters, client certificates with OCSP checks, OCSP
  stapling fetched from the responder and certificate compression per
  listener, one
  certificate per site chosen by SNI with the same lookup as `Host`, a
  default certificate for handshakes without a matching name. Certificates
  and keys are checked when a snapshot is loaded, and the TLS contexts are
  built before a swap, so a snapshot OpenSSL rejects is refused whole.
- TLS to upstreams: verification against a CA bundle, SNI, a client
  certificate, versions and ciphers (nginx `proxy_ssl_*`).
- L4 streams (nginx `stream`): TCP and UDP relays, TLS termination,
  ClientHello preread for SNI routing, PROXY protocol v1 to upstreams,
  allow/deny, connection limits and session logs.
- Response cache as nginx `proxy_cache`: one file per entry named by the MD5
  of the key under `levels` directories, an index rebuilt at start, eviction
  by size, entry count and inactivity, freshness from X-Accel-Expires,
  Cache-Control and Expires before the route's valid times, Vary, min_uses,
  cache lock, stale answers on error, timeout, update and listed statuses
  (with stale-while-revalidate and stale-if-error), background update,
  revalidation with conditional requests, HEAD fetched as GET, slices
  (nginx slice: ranges of a fixed size fetched and stored apart), Range and
  conditional requests on hits, and `$upstream_cache_status`. The control
  plane purges by key, key prefix, Cache-Tag or a whole zone.
- HTTP/3 over QUIC (`quinn` and `h3`) on TLS listeners that enable it, on
  the same UDP address, with OpenSSL's TLS 1.3 (3.5 or newer) and the
  listener's settings: the sites' certificates chosen by SNI, groups (the
  hybrid post-quantum X25519MLKEM768 first by default), session tickets,
  client certificates, 0-RTT (`$ssl_early_data`) and, with OpenSSL 4, ECH.
  Packets are protected with `aws-lc-rs`. TLS responses advertise it with
  Alt-Svc. Requests run through the same phases as HTTP/1.1 and HTTP/2.
- HTTP/2 through ALPN (the `h2` crate) on TLS listeners. Each stream runs
  through the same phases, proxying, logs and metrics as HTTP/1.1.
- WebSocket and other `Connection: upgrade` switches relayed after the
  upstream's 101; over HTTP/2 a WebSocket opens with extended CONNECT
  (RFC 8441) and reaches the upstream as an HTTP/1.1 Upgrade request.
- Response and upstream request headers set, added or removed per route
  (nginx `add_header` with `always`, `proxy_set_header`,
  `proxy_hide_header`), with variables such as `$request_id` and `$scheme`.
- Response filters per route in nginx order: `sub_filter`, `charset`
  recoding, `userid` cookies, `addition` (before and after URIs) and `ssi`
  (`include` virtual, file, set and stub, `echo`, `set`, `config`,
  `if`/`elif`/`else` with regexes, `block`), with gzip and gunzip around
  them. `addition`, `ssi` includes and `mirror` (copies of a request with
  its body to other URIs, answers dropped) run as nginx subrequests
  through the same phases, reaching `internal` routes.
- Redirect to https per site, and ACME HTTP-01 and TLS-ALPN-01 challenges
  handed down by the control plane.
- Access logs per route in nginx `log_format` syntax with `escape=json`,
  to stdout, stderr or files, written by a background thread; lines are
  dropped and counted when it falls behind. SIGUSR1 reopens files.
- Prometheus metrics on `--metrics` (default `127.0.0.1:9145/metrics`):
  requests and latency per site and route, upstream responses, failures,
  latency and health per target, connections, TLS handshake errors and
  snapshot swaps. Counters survive swaps. `GET /ready` on the same port
  answers 200 once a snapshot serves, 503 before, for readiness probes.
- Binary upgrades without dropping connections, as nginx's USR2: on SIGUSR2
  (or when a new binary is started by hand on the same `--data`) the new
  process takes the listening sockets from the running one over
  `<data>/proxy/upgrade.sock` (SCM_RIGHTS), loads the last-known-good
  snapshot and starts accepting; the old one then stops accepting, closes
  idle keepalive connections, sends HTTP/2 GOAWAY, lets requests in progress
  finish for up to `--drain` seconds and exits. A new process that fails to
  start leaves the old one serving. SIGQUIT is the same graceful stop
  without a successor. Under systemd, run as `Type=notify` with
  `NotifyAccess=all`; the new process reports itself as `MAINPID`.
- Connection limit: `--connections <n>` caps open client connections for
  the whole process (HTTP and stream listeners). A connection over the cap
  is closed at accept and counted in `proxelo_connections_refused_total`
  and as accepted but not handled in stub_status. 0 (the default) is no
  limit.
- Live Tap: while the control plane asks, finished requests matching its
  filter (sites, routes, client CIDRs, sampling) are sent in batches with
  status, timing, upstream and the requested headers, at most 100 a second;
  without a filter the cost is one atomic load per request.

Snapshots arrive as bytes and are checked against their SHA-256 hash
before they are applied or written as the last-known-good snapshot. A
replaced snapshot is freed on a separate thread.

Requests go upstream with `Host` set to the upstream's name, as nginx's
default `proxy_set_header Host $proxy_host`, unless a header operation sets
it.

Behaviour follows nginx defaults where the snapshot has no setting yet:
timeouts (`client_header_timeout 60s`, `keepalive_timeout 75s`,
`proxy_read_timeout 60s`, ...), `client_max_body_size 1m`, error pages,
the 301 for directories without a trailing slash, `proxy_next_upstream error
timeout` and the response headers nginx hides from upstreams.

## Layout

| Crate | Purpose |
|---|---|
| `crates/proxy` | `proxelo-proxy` binary |
| `crates/snapshot` | Validates snapshots and builds the runtime form (host and route lookup with PCRE2, route conditions with CEL, templates, resolved upstream targets) |
| `crates/http1` | HTTP/1.1 codec: in-place parsing, strict framing, chunked decoding, path normalization |
| `crates/server` | Accept loop, TLS (`tls.rs`) and HTTP/2 (`h2.rs`), request phases (shared with the simulator), variables, static files, proxying, upstream state, header changes, access logs, metrics, snapshot swap, listening sockets that follow the snapshot |
| `crates/ossl` | The few OpenSSL calls the `openssl` crate has no safe API for (FFI) |
| `crates/gd` | The libgd calls of image_filter, as nginx makes them (FFI) |
| `crates/xslt` | The libxml2 and libxslt calls of the XSLT filter, as nginx makes them (FFI) |
| `crates/sockopt` | Listening socket options socket2 has no API for: TCP Fast Open and deferred accept (FFI) |
| `crates/sync` | Control plane client: receives snapshots over the control socket, acks them and reports traffic counters every 5 s for the commit-confirm guard |
| `fuzz` | `cargo fuzz` targets for the codec (separate workspace, nightly) |

## Build

```sh
cargo build --release      # builds the bundled PCRE2; links OpenSSL 3 found by
                           # pkg-config or Homebrew (or set OPENSSL_DIR), and
                           # libgd and libxslt found by pkg-config (libgd-dev
                           # libxslt1-dev, brew gd libxslt)
./target/release/proxelo-proxy version
./target/release/proxelo-proxy check snapshot.bin
./target/release/proxelo-proxy serve snapshot.bin --workers 4 --runtime per-core
./target/release/proxelo-proxy run --data /var/lib/proxelo --socket /run/proxelo/control.sock
```

`run` starts from the last-known-good snapshot in `<data>/proxy/lkg.snap` if
there is one, connects to the control plane socket and reconnects with backoff
whenever the stream ends. Each pushed snapshot is validated, built and swapped
in, then written to the LKG file; a snapshot that fails (for example a
listener address already in use) is acked as rejected and the previous one
keeps serving. Listening sockets follow the snapshot: added addresses are
bound before the swap, removed ones closed after it, unchanged ones stay open.
Connections accepted on a removed address close at their next request.

A control plane on another host is reached over its TLS node port with a
node token instead of the socket:

```sh
./target/release/proxelo-proxy run --data /var/lib/proxelo --node-id edge-1 \
  --control control.example:9444 \
  --control-fingerprint <sha256 shown with the token> \
  --node-token-file /etc/proxelo/node.token
```

The certificate is pinned by its SHA-256 fingerprint; `PROXELO_NODE_TOKEN`
can carry the token instead of the file, which is read again on every
reconnect, so a replaced token takes effect without a restart. `--node-id`
must be the name the token was made for, or `<name>/<member>` for one of
several proxies sharing it (replicas of a Deployment); these serve what
names `<name>`. Listeners, streams and mail servers that name other nodes in
the snapshot are not bound here.

`check` builds the runtime form too, so it rejects anything `serve` would,
including listener and target addresses that do not resolve.

### Docker

The `Dockerfile` builds an Alpine image that runs as an unprivileged user and
starts `proxelo-proxy run`, with its data in the `/var/lib/proxelo` volume and
the control socket in `/run/proxelo`. It links jemalloc, since musl's malloc
serializes threads; `--build-arg FEATURES=mimalloc` (or `""` for musl's)
picks another allocator.

```sh
docker pull ghcr.io/null-variable/proxelo-proxy:0.1.0  # or 0.1, latest; edge follows main
docker build -t proxelo-proxy .                         # or build it
```

`.github/workflows/image.yml` publishes the image for linux/amd64 and
linux/arm64: `edge` from main, `X.Y.Z`, `X.Y` and `latest` from `v*` tags.

`compose.yaml` serves a compiled snapshot file without a control plane,
for trying a configuration:

```sh
(cd ../proxelo && go run ./cmd/proxelo compile examples/basic.json ../proxelo-proxy/snapshot.bin)
docker compose up --build              # listener 8080, metrics on 127.0.0.1:9145
curl -H 'Host: example.com' http://127.0.0.1:8080/
```

`PROXELO_SNAPSHOT` points at another snapshot file, `PROXELO_HTTP_PORT` and
`PROXELO_METRICS_PORT` change the host ports, and `PROXELO_FEATURES` picks the
allocator. A snapshot with listeners on other ports needs matching `ports:`
entries. To run the proxy under the control plane, use the `compose.yaml` in
[proxelo](https://github.com/null-variable/proxelo), which builds this
repository next to it.

### Runtime and allocator candidates

The runtime and allocator are still being chosen by benchmark. Both candidates of each are built in:

| Choice | How |
|---|---|
| Multi-threaded Tokio, one socket per address | `--runtime shared` (default) |
| One single-threaded runtime per worker, one `SO_REUSEPORT` socket per worker | `--runtime per-core` |
| jemalloc | `cargo build --release --features jemalloc` |
| mimalloc | `cargo build --release --features mimalloc` |

## Development rules

- No `unsafe` outside crates created specifically for FFI. The workspace sets `unsafe_code = "forbid"`.
- `cargo fmt`, `cargo clippy -- -D warnings` and `cargo test` must pass.
- The request path must not allocate per request once a connection is warm.
  `crates/server/tests/alloc.rs` serves static and proxied requests on a warm
  keepalive connection under a counting allocator and fails on any allocation.

### Fuzzing

Needs a nightly toolchain and `cargo install cargo-fuzz`:

```sh
cd fuzz
cargo +nightly fuzz run request -- -max_total_time=3600
```

Targets: `request`, `response`, `chunked`, `path`. CI runs each for two minutes.

## Contributors

We use [All Contributors](https://allcontributors.org/) to recognize code and non-code contributions.

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/th-release"><img src="https://avatars.githubusercontent.com/u/84012697?v=4&size=100" width="100px" height="100px" alt="cth.release"/><br /><sub><b>cth.release</b></sub></a><br /><a href="https://github.com/null-variable/proxelo-proxy/commits?author=th-release" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/pmh-only"><img src="https://avatars.githubusercontent.com/u/39158228?v=4&size=100" width="100px" height="100px" alt="Minhyeok Park"/><br /><sub><b>Minhyeok Park</b></sub></a><br /><a href="#infra-pmh-only" title="Infrastructure (Hosting, Build-Tools, etc)">🚇</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
