# Multi-stage production Dockerfile for HIVE MIND sovereign peer daemon (`hived`)
FROM rust:1.88-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release -p hive-node

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 hive

COPY --from=builder /build/target/release/hived /usr/local/bin/hived
RUN mkdir -p /data && chown hive:hive /data

USER hive
WORKDIR /data
EXPOSE 7701

HEALTHCHECK --interval=5s --timeout=2s --retries=5 \
  CMD curl -fsS http://127.0.0.1:7701/health || exit 1

ENTRYPOINT ["/usr/local/bin/hived"]
