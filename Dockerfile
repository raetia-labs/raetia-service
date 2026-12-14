# syntax=docker/dockerfile:1.7

# ---- builder ----
FROM rust:1-bookworm AS builder
WORKDIR /src

# Copy everything and build in one step.
# We rely on BuildKit's remote cache (GHA cache in CI) for dep-reuse across runs,
# not on a dockerfile-local dummy-main trick.
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p raetia-service && \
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
