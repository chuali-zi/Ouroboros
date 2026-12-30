# syntax=docker/dockerfile:1

FROM golang:1.22 AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod ./
COPY cmd ./cmd
COPY config ./config
COPY internal ./internal

RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ouroboros        ./cmd/ouroboros && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ouroboros-bridge ./cmd/ouroboros-bridge && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ouroboros-edge   ./cmd/ouroboros-edge && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ouroboros-forge  ./cmd/ouroboros-forge && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ouroboros-sim    ./cmd/ouroboros-sim

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="Ouroboros Active Defense Suite" \
      org.opencontainers.image.description="Zero-dependency Go active-defense cyclic honeypot, Fail-Open shadow-diversion edge proxy, bridge, forge, and simulator." \
      org.opencontainers.image.version="v4.1.0" \
      org.opencontainers.image.source="https://github.com/chuali-zi/Ouroboros"

COPY --from=builder /out/ouroboros /out/ouroboros-bridge /out/ouroboros-edge /out/ouroboros-forge /out/ouroboros-sim /usr/local/bin/
COPY --from=builder /src/config/presets/ /etc/ouroboros/presets/

USER 65532:65532

EXPOSE 8080 8000 2222

ENTRYPOINT ["/usr/local/bin/ouroboros"]
CMD ["serve", "-listen", "0.0.0.0:8080", "-console", "off", "-log", "-", "-log-format", "ocsf"]
