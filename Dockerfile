FROM node:26-alpine@sha256:8996bb5821d62a8fd9bb27c1cb07462f3fdce6e47d640c6a881ead0b064ce216 AS frontend
WORKDIR /src/web
RUN apk add --no-cache python3
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src/ ./src/
COPY extension/browser-field-labeler/ /src/extension/browser-field-labeler/
COPY governance/static/ /src/governance/static/
RUN npm run build

FROM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS backend
WORKDIR /src/backend
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
ARG GOPROXY=https://proxy.golang.org,direct
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
COPY endpoint/windows-enterprise/ /src/endpoint/windows-enterprise/
RUN go build -trimpath -o /out/scarlet-server ./cmd/server \
    && go build -trimpath -o /out/scarlet-agent ./cmd/agent \
    && go build -trimpath -o /out/scarlet-runtime-agent ./cmd/runtime-agent \
    && go build -trimpath -o /out/scarlet-gateway-log ./cmd/gateway-log \
    && go build -trimpath -o /out/scarlet-discovery-agent ./cmd/discovery-agent \
    && go build -trimpath -o /out/scarlet-value-fingerprint ./cmd/value-fingerprint \
    && go build -trimpath -o /out/scarlet-classification-delivery-agent ./cmd/classification-delivery-agent \
    && go build -trimpath -o /out/scarlet-application-agent ./cmd/application-agent \
    && go build -trimpath -o /out/scarlet-control-agent ./cmd/control-agent \
    && go build -trimpath -o /out/scarlet-event-bridge ./cmd/event-bridge
RUN go build -trimpath -o /out/scarlet-data-transfer-guard ./cmd/data-transfer-guard
RUN go build -trimpath -o /out/scarlet-ai-security-agent ./cmd/ai-security-agent
RUN go build -trimpath -o /out/scarlet-ai-security-receipts ./cmd/ai-security-receipts
RUN go build -trimpath -o /out/scarlet-ai-document-file-source ./cmd/ai-document-file-source
RUN go build -trimpath -o /out/scarlet-media-inspector ./cmd/media-inspector
RUN go build -trimpath -o /out/scarlet-ai-gateway ./cmd/ai-gateway \
    && go build -trimpath -o /out/scarlet-gateway-audit-export ./cmd/gateway-audit-export
RUN go build -trimpath -o /out/scarlet-endpoint-agent ./cmd/endpoint-agent \
    && GOOS=windows GOARCH=amd64 go build -trimpath -o /downloads/scarlet-endpoint-agent-windows-amd64.exe ./cmd/endpoint-agent \
    && GOOS=windows GOARCH=arm64 go build -trimpath -o /downloads/scarlet-endpoint-agent-windows-arm64.exe ./cmd/endpoint-agent \
    && go run ./cmd/endpoint-package -source /src/endpoint/windows-enterprise -binaries /downloads -out /downloads/windows-enterprise-deployment.zip
RUN set -eu; \
    mkdir -p /tmp/endpoint-discovery; \
    for platform in darwin linux; do \
        for arch in amd64 arm64; do \
            GOOS="$platform" GOARCH="$arch" go build -trimpath -o /tmp/endpoint-discovery/scarlet-endpoint-agent ./cmd/endpoint-agent; \
            tar -C /tmp/endpoint-discovery -czf "/downloads/scarlet-endpoint-agent-$platform-$arch.tar.gz" scarlet-endpoint-agent; \
        done; \
    done; \
    cd /downloads; sha256sum scarlet-endpoint-agent-* > endpoint-agent-sha256.txt
COPY endpoint/windows-discovery/ /src/endpoint/windows-discovery/
RUN go run ./cmd/endpoint-package -discovery -source /src/endpoint/windows-discovery -binaries /downloads -out /downloads/scarlet-windows-ai-discovery.zip \
    && cp /src/endpoint/windows-discovery/README.md /downloads/windows-discovery-deployment.md
COPY endpoint/host-protection/export-fleet.sh endpoint/host-protection/operate-shield.sh endpoint/host-protection/THIRD_PARTY_NOTICES /tmp/host-protection/
COPY LICENSE /tmp/host-protection/LICENSE
COPY docs/host-protection.md /downloads/host-protection.md
RUN set -eu; \
    cp /downloads/host-protection.md /tmp/host-protection/README.md; \
    for arch in amd64 arm64; do \
        GOOS=linux GOARCH="$arch" go build -trimpath -o /tmp/host-protection/scarlet-event-bridge ./cmd/event-bridge; \
        tar -C /tmp/host-protection -czf "/downloads/scarlet-host-protection-linux-$arch.tar.gz" \
            README.md LICENSE THIRD_PARTY_NOTICES export-fleet.sh operate-shield.sh scarlet-event-bridge; \
    done; \
    cd /downloads; \
    sha256sum scarlet-host-protection-linux-*.tar.gz > scarlet-host-protection-sha256.txt; \
    for arch in amd64 arm64; do \
        ln -s "scarlet-host-protection-linux-$arch.tar.gz" "scarlet-shirudo-linux-$arch.tar.gz"; \
    done; \
    ln -s host-protection.md shirudo.md; \
    sha256sum scarlet-shirudo-linux-*.tar.gz > scarlet-shirudo-sha256.txt

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
WORKDIR /app
COPY --from=backend /out/ /usr/local/bin/
COPY --from=frontend /src/web/dist/ /app/web/
COPY --from=backend /downloads/ /app/web/downloads/
COPY docs/endpoint-channel-enforcement.md docs/windows-native-endpoint-observation.md docs/windows-enterprise-native-controls.md docs/windows-clipboard-session.md /app/web/downloads/
RUN set -eu; \
    cd /app/web/downloads; \
    { \
        printf '%s\n' '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>赤翎下载</title></head><body><h1>赤翎下载</h1><ul>'; \
        for file in *; do \
            case "$file" in \
                index.html|shirudo.md|scarlet-shirudo-*|*[!a-zA-Z0-9._-]*) continue ;; \
            esac; \
            if [ -f "$file" ]; then printf '<li><a href="%s">%s</a></li>\n' "$file" "$file"; fi; \
        done; \
        printf '%s\n' '</ul></body></html>'; \
    } > index.html
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["scarlet-server"]
