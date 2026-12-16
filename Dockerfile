# syntax=docker/dockerfile:1.7

# ---- builder ----
FROM rust:1-bookworm AS builder
WORKDIR /src

# Which Cargo features to build with. Overridable at build time:
#   docker build --build-arg CARGO_FEATURES="" ...                 # production/pilot build
#   docker build --build-arg CARGO_FEATURES="demo" ...             # demo build (default)
#
# The `demo` feature enables the /v1/demo/* endpoints that back
# demo.raetia.swiss (per-user sandbox tenants). Pilots/customers should
# build without it. See crates/service/Cargo.toml for the rationale.
ARG CARGO_FEATURES=demo

# Copy everything and build in one step.
# We rely on BuildKit's remote cache (GHA cache in CI) for dep-reuse across runs,
# not on a dockerfile-local dummy-main trick.
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    if [ -n "$CARGO_FEATURES" ]; then \
        cargo build --release -p raetia-service --features "$CARGO_FEATURES"; \
    else \
        cargo build --release -p raetia-service; \
    fi && \
    cp target/release/raetia-service /tmp/raetia-service && \
    strip /tmp/raetia-service

# ---- runtime ----
FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=builder /tmp/raetia-service /app/raetia-service
# migrations ship with the image so the service can run them at startup
COPY --from=builder /src/crates/service/migrations /app/migrations

ENV RUST_LOG=info,raetia_service=debug \
    BIND=0.0.0.0:8080

EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/app/raetia-service"]
