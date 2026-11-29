# Stage 1: Build Vue 3 + TypeScript SOC Frontend
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build Pure-Go Static Server & Probe Binaries (CGO_ENABLED=0)
FROM golang:1.26-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/internal/api/webdist ./internal/api/webdist
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN mkdir -p /out/probes && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X nettrap/internal/version.Version=1.0.0" \
    -o /out/nettrap-server ./cmd/nettrap-server && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X nettrap/internal/version.Version=1.0.0" \
    -o /out/nettrap-probe ./cmd/nettrap-probe && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X nettrap/internal/version.Version=1.0.0" \
    -o /out/probes/nettrap-probe-linux-amd64 ./cmd/nettrap-probe && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -trimpath -ldflags="-s -w -X nettrap/internal/version.Version=1.0.0" \
    -o /out/probes/nettrap-probe-linux-arm64 ./cmd/nettrap-probe && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X nettrap/internal/version.Version=1.0.0" \
    -o /out/probes/nettrap-probe-windows-amd64.exe ./cmd/nettrap-probe && \
    go run ./cmd/pepatch /out/probes/nettrap-probe-windows-amd64.exe

# Stage 3a: Server Image (Web Console :8090 + Probe Hub :50006 + One-Click Probe Downloads)
FROM alpine:3.20 AS server
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S nettrap && adduser -S -G nettrap -H -s /sbin/nologin nettrap && \
    mkdir -p /etc/nettrap /var/lib/nettrap/backups /var/log/nettrap /usr/local/share/nettrap/probes && \
    chown -R nettrap:nettrap /var/lib/nettrap /var/log/nettrap && chmod 0700 /var/lib/nettrap
COPY --from=go-builder /out/nettrap-server /usr/local/bin/nettrap-server
COPY --from=go-builder /out/probes/ /usr/local/share/nettrap/probes/
COPY configs/server.yaml /etc/nettrap/server.yaml
RUN chown root:nettrap /etc/nettrap/server.yaml && chmod 0640 /etc/nettrap/server.yaml
USER nettrap
WORKDIR /var/lib/nettrap
VOLUME ["/var/lib/nettrap"]
EXPOSE 8090 50006
ENTRYPOINT ["/usr/local/bin/nettrap-server"]
CMD ["-config", "/etc/nettrap/server.yaml", "-foreground"]

# Stage 3b: Probe Image (Honeypot Listeners + Local DB + 50006 Sync)
FROM alpine:3.20 AS probe
RUN apk add --no-cache ca-certificates tzdata libcap && \
    addgroup -S nettrap && adduser -S -G nettrap -H -s /sbin/nologin nettrap && \
    mkdir -p /etc/nettrap /var/lib/nettrap-probe/backups /var/lib/nettrap-probe/certs /var/log/nettrap && \
    chown -R nettrap:nettrap /var/lib/nettrap-probe /var/log/nettrap && chmod 0700 /var/lib/nettrap-probe
COPY --from=go-builder /out/nettrap-probe /usr/local/bin/nettrap-probe
COPY configs/probe.yaml /etc/nettrap/probe.yaml
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/nettrap-probe && \
    chown root:nettrap /etc/nettrap/probe.yaml && chmod 0640 /etc/nettrap/probe.yaml
USER nettrap
WORKDIR /var/lib/nettrap-probe
VOLUME ["/var/lib/nettrap-probe"]
EXPOSE 21 22 80 443 445 1433 3389 6379 8080 8443 8848
ENTRYPOINT ["/usr/local/bin/nettrap-probe"]
CMD ["-config", "/etc/nettrap/probe.yaml", "-foreground"]
