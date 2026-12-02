# =============================================================================
# Stage 1: Hardened Release Builder (Rust 1.87 on Debian Bookworm)
# Inherits [profile.release]: lto = "fat", codegen-units = 1, panic = "abort", strip = true
# =============================================================================
FROM rust:1.87-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/vajra-q

# Copy workspace manifests and source crates
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Build stripped release binary with fat LTO
RUN cargo build --release -p vajra-gateway --locked

# =============================================================================
# Stage 2: Minimal Non-Root Runtime Image
# =============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system vajra \
    && useradd --system --gid vajra --no-create-home --shell /usr/sbin/nologin vajra

COPY --from=builder /usr/src/vajra-q/target/release/vajra-gateway /usr/local/bin/vajra-gateway

ENV VAJRA_BIND_ADDR=0.0.0.0:8080
EXPOSE 8080

USER vajra

ENTRYPOINT ["/usr/local/bin/vajra-gateway"]
