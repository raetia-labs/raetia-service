# syntax=docker/dockerfile:1.7

# ---- builder ----
FROM rust:1.83-bookworm AS builder
WORKDIR /src

# Pre-cache deps: copy manifests, build a stub, then the real source.
COPY Cargo.toml Cargo.lock* ./
COPY crates/common/Cargo.toml   crates/common/Cargo.toml
COPY crates/service/Cargo.toml  crates/service/Cargo.toml
RUN mkdir -p crates/common/src crates/service/src && \
    echo "fn main() {}" > crates/service/src/main.rs && \
    echo "pub fn _stub() {}" > crates/common/src/lib.rs && \
    cargo build --release -p raetia-service && \
    rm -rf crates/common/src crates/service/src

COPY . .
RUN cargo build --release -p raetia-service && \
    strip target/release/raetia-service

# ---- runtime ----
FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=builder /src/target/release/raetia-service /app/raetia-service
# migrations ship with the image so the service can run them at startup
COPY --from=builder /src/crates/service/migrations /app/migrations

ENV RUST_LOG=info,raetia_service=debug \
    BIND=0.0.0.0:8080

EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/app/raetia-service"]
