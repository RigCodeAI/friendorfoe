# Build from the repository root, which holds the library the sidecar links:
#
#   docker build -f integrations/envoy/Dockerfile -t friendorfoe-envoy .

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY crates crates
COPY integrations/envoy integrations/envoy
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/integrations/envoy/target \
    cargo build --release --locked --manifest-path integrations/envoy/Cargo.toml \
    && cp integrations/envoy/target/release/friendorfoe-envoy /friendorfoe-envoy

# No shell and no package manager: only the binary and the C library it needs.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /friendorfoe-envoy /usr/local/bin/friendorfoe-envoy
COPY LICENSE.md /LICENSE.md
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/friendorfoe-envoy"]
