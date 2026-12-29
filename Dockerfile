# syntax=docker/dockerfile:1

FROM rust:1.85-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release -p grantwall

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /build/target/release/grantwall /usr/local/bin/grantwall

ENV LISTEN_ADDR="0.0.0.0:8080"
ENV GRANTWALL_LOG_FORMAT="json"
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/grantwall"]
