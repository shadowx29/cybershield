# ============ CyberShield AI — Rust Backend ============
# Multi-stage build: compile in full toolchain, run in slim image.
#
# sqlx query! macros are verified offline via the .sqlx/ metadata directory
# (generated with `cargo sqlx prepare`), so no database is needed at build time.

FROM rust:1.99-bookworm AS builder
WORKDIR /app

ENV SQLX_OFFLINE=true

# Cache dependencies: build an empty shell first.
COPY Cargo.toml Cargo.lock ./
COPY .sqlx ./.sqlx
RUN mkdir -p src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked || true

# Now copy real sources and build.
COPY migrations ./migrations
COPY src ./src
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/target/release/cybershield-rust /usr/local/bin/cybershield-rust
COPY migrations ./migrations

ENV PORT=8081 \
    RUST_LOG=info
EXPOSE 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -sf http://localhost:8081/health || exit 1

CMD ["cybershield-rust"]
