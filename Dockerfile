ARG RUST_IMAGE=docker.io/library/rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:25ac8f0c3b2334a9eb05452266bd4697864a8c8ef0ef71e5e6480d7f92868329

FROM ${RUST_IMAGE} AS build
ARG TARGETARCH
ARG VERSION=
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) triple=x86_64-unknown-linux-musl ;; \
      arm64) triple=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && rustup target add "${triple}" \
 && echo "${triple}" > /target-triple
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN mkdir -p ui/dist
ENV CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_TERM_COLOR=never
RUN --mount=type=secret,id=platform_token,required=false \
    if [ -s /run/secrets/platform_token ]; then \
      git config --global url."https://x-access-token:$(cat /run/secrets/platform_token)@github.com/frans-hub-io/".insteadOf "https://github.com/frans-hub-io/"; \
      export CARGO_NET_GIT_FETCH_WITH_CLI=true; \
    fi \
 && triple="$(cat /target-triple)" \
 && FASTSTEER_BUILD_VERSION="${VERSION}" \
    RUSTFLAGS="--remap-path-prefix=${CARGO_HOME}=/cargo --remap-path-prefix=/src=/build -C target-feature=+crt-static" \
    cargo build --release --locked --target "${triple}" -p faststeer-server --bin faststeer \
 && rm -f /root/.gitconfig \
 && install -D -m 0755 "target/${triple}/release/faststeer" /out/usr/local/bin/faststeer

FROM ${RUNTIME_IMAGE}
ARG VERSION=0.1.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="FastSteer" \
      org.opencontainers.image.description="Kubernetes-native browser session broker for Playwright tests and AI agents" \
      org.opencontainers.image.url="https://faststeer.franshub.io/" \
      org.opencontainers.image.documentation="https://faststeer.franshub.io/" \
      org.opencontainers.image.source="https://github.com/frans-hub-io/faststeer" \
      org.opencontainers.image.vendor="FransHub" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/usr/local/bin/faststeer /usr/local/bin/faststeer
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/faststeer"]
CMD ["serve"]
