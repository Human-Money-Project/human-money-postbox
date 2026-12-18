# syntax=docker/dockerfile:1
# Multi-stage build for human-money-postbox (BuildKit context `humoco-proto` -> ../../humoco-proto)
FROM rust:1.94-bookworm AS builder

WORKDIR /workspace/human-money-postbox/rust
COPY --from=humoco-proto Cargo.toml /workspace/humoco-proto/
COPY --from=humoco-proto src /workspace/humoco-proto/src
COPY rust/Cargo.toml rust/Cargo.lock ./
COPY rust/src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home humoco

WORKDIR /var/lib/human-money-postbox
COPY --from=builder /workspace/human-money-postbox/rust/target/release/human-money-postbox /usr/local/bin/human-money-postbox
COPY config.example.toml /etc/human-money-postbox/config.example.toml

RUN mkdir -p /var/lib/human-money-postbox/data \
    && chown -R humoco:humoco /var/lib/human-money-postbox \
    && chmod 0700 /var/lib/human-money-postbox/data \
    && chmod 0755 /etc/human-money-postbox \
    && chmod 0644 /etc/human-money-postbox/config.example.toml
USER humoco

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -sf http://127.0.0.1:8080/sync.php?info >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/human-money-postbox"]
CMD ["serve", "--config", "/etc/human-money-postbox/config.toml", "--bind", "0.0.0.0:8080"]
