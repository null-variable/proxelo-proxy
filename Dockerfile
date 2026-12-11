# syntax=docker/dockerfile:1
# proxelo-proxy image on Alpine. FEATURES picks an allocator: "", jemalloc or
# mimalloc. musl's own malloc serializes threads, so the published image
# uses jemalloc, which on glibc kept up with the system allocator at the
# lowest memory.
#   docker build -t proxelo-proxy .
#   docker build -t proxelo-proxy:mimalloc --build-arg FEATURES=mimalloc .
FROM rust:1.98-alpine3.24 AS build
RUN apk add --no-cache musl-dev make git pkgconf perl openssl-dev gd-dev libxml2-dev libxslt-dev
ARG FEATURES="jemalloc"
WORKDIR /src
COPY . .
# Link OpenSSL, libgd and libxslt dynamically, as on glibc.
ENV RUSTFLAGS="-C target-feature=-crt-static"
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p proxelo-proxy ${FEATURES:+--features "$FEATURES"} \
 && cp target/release/proxelo-proxy /proxelo-proxy

FROM alpine:3.24
RUN apk add --no-cache ca-certificates libssl3 libgcc gd libxml2 libxslt \
 && addgroup -S -g 10001 proxelo \
 && adduser -S -D -H -u 10001 -G proxelo -h /var/lib/proxelo proxelo \
 && install -d -o proxelo -g proxelo -m 0750 /var/lib/proxelo /run/proxelo
COPY --from=build /proxelo-proxy /usr/local/bin/proxelo-proxy
USER proxelo
# The last-known-good snapshot lives here; the control socket directory is
# shared with the control plane container.
VOLUME ["/var/lib/proxelo"]
# SIGQUIT lets open connections finish (up to --drain seconds).
STOPSIGNAL SIGQUIT
ENTRYPOINT ["proxelo-proxy"]
CMD ["run", "--data", "/var/lib/proxelo", "--socket", "/run/proxelo/control.sock"]
