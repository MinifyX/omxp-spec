# OMXP reference binaries for the Compose demo (TEST ONLY). Build context:
# reference/ (see compose.yaml).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --features testdns \
      --bin omxp-server --bin omxp-log --bin omxp-testdns \
 && cp target/release/omxp-server target/release/omxp-log target/release/omxp-testdns /usr/local/bin/

FROM debian:trixie-slim
RUN useradd --system --uid 10001 omxp \
 && mkdir /data /certs /loginfo && chown omxp /data /certs /loginfo
COPY --from=build /usr/local/bin/omxp-server /usr/local/bin/omxp-log /usr/local/bin/omxp-testdns /usr/local/bin/
USER omxp
