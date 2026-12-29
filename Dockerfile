# syntax=docker/dockerfile:1
# proxelo-proxy image on Alpine. FEATURES picks an allocator: "", jemalloc or
# mimalloc. musl's own malloc serializes threads, so the published image
# uses jemalloc, which on glibc kept up with the system allocator at the
# lowest memory.
#   docker build -t proxelo-proxy .
#   docker build -t proxelo-proxy:mimalloc --build-arg FEATURES=mimalloc .

# Encrypted Client Hello needs OpenSSL 4, which Alpine does not package yet.
# The options are those of Alpine's own openssl. Its security updates do not
# come with the base image: raise the version and checksum here.
FROM alpine:3.25 AS openssl
ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
RUN apk add --no-cache build-base perl linux-headers
WORKDIR /openssl
RUN wget -qO /openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
 && echo "$OPENSSL_SHA256  /openssl.tar.gz" | sha256sum -c - \
 && tar -xzf /openssl.tar.gz --strip-components=1 \
 && case "$(uname -m)" in x86_64) opt=enable-ec_nistp_64_gcc_128 ;; *) opt= ;; esac \
 && ./Configure --prefix=/usr/local --libdir=lib --openssldir=/etc/ssl \
      shared enable-ktls no-zlib no-async no-comp no-idea no-mdc2 no-rc5 \
      no-ec2m no-ssl3 no-seed no-weak-ssl-ciphers no-tests no-docs $opt \
 && make -j"$(nproc)" \
 && make install_sw DESTDIR=/out

FROM rust:1.100-alpine3.24 AS build
RUN apk add --no-cache musl-dev make git pkgconf perl gd-dev libxml2-dev libxslt-dev
COPY --from=openssl /out/usr/local/ /usr/local/
ENV OPENSSL_DIR=/usr/local
ARG FEATURES="jemalloc"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
# Link OpenSSL, libgd and libxslt dynamically, as on glibc.
ENV RUSTFLAGS="-C target-feature=-crt-static"
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p proxelo-proxy ${FEATURES:+--features "$FEATURES"} \
 && cp target/release/proxelo-proxy /proxelo-proxy

FROM alpine:3.25
RUN apk add --no-cache ca-certificates libgcc gd libxml2 libxslt \
 && addgroup -S -g 10001 proxelo \
 && adduser -S -D -H -u 10001 -G proxelo -h /var/lib/proxelo proxelo \
 && install -d -o proxelo -g proxelo -m 0750 /var/lib/proxelo /run/proxelo
COPY --from=openssl /out/usr/local/lib/libssl.so.4 /out/usr/local/lib/libcrypto.so.4 /usr/local/lib/
COPY --from=build /proxelo-proxy /usr/local/bin/proxelo-proxy
USER proxelo
# The last-known-good snapshot lives here; the control socket directory is
# shared with the control plane container.
VOLUME ["/var/lib/proxelo"]
# SIGQUIT lets open connections finish (up to --drain seconds).
STOPSIGNAL SIGQUIT
ENTRYPOINT ["proxelo-proxy"]
CMD ["run", "--data", "/var/lib/proxelo", "--socket", "/run/proxelo/control.sock"]
