ARG NODE_IMAGE=docker.io/library/node:24.22.3-trixie-slim@sha256:af02d57b57719b9657a45199a79264a9437940cd55b3c7b3fc99615654f124a0
ARG BASE_IMAGE=docker.io/library/busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS deps
ARG PLAYWRIGHT_VERSION=1.65.1
ENV CI=true \
    npm_config_audit=false \
    npm_config_fund=false \
    npm_config_update_notifier=false
WORKDIR /opt/faststeer
COPY locks/${PLAYWRIGHT_VERSION}/package.json locks/${PLAYWRIGHT_VERSION}/package-lock.json ./
RUN npm ci --ignore-scripts \
 && test "$(node -p "require('./node_modules/playwright-core/package.json').version")" = "${PLAYWRIGHT_VERSION}" \
 && rm -f package.json package-lock.json \
 && find /opt/faststeer -type d -exec chmod 0755 {} + \
 && find /opt/faststeer -type f -exec chmod 0644 {} +

FROM ${BASE_IMAGE}
ARG PLAYWRIGHT_VERSION=1.65.1
ARG REVISION=unknown
LABEL org.opencontainers.image.title="FastSteer Playwright server" \
      org.opencontainers.image.description="playwright-core ${PLAYWRIGHT_VERSION} for run-server, copied into FastSteer session pods by an init container" \
      org.opencontainers.image.url="https://faststeer.franshub.io/" \
      org.opencontainers.image.source="https://github.com/frans-hub-io/faststeer" \
      org.opencontainers.image.vendor="FransHub" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${PLAYWRIGHT_VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=deps --chown=1001:1001 /opt/faststeer/node_modules /opt/faststeer/node_modules
COPY --chown=1001:1001 --chmod=0755 make-browsers-path.sh /opt/faststeer/bin/make-browsers-path.sh
COPY --chown=1001:1001 --chmod=0644 run-server.cjs /opt/faststeer/bin/run-server.cjs
USER 65534:65534
CMD ["/bin/cp", "-a", "/opt/faststeer/.", "/faststeer/"]
