# Build the same service entry point as the native packages, not lab tools.
ARG GO_IMAGE=golang:1.27.5-bookworm
FROM ${GO_IMAGE} AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
COPY packaging/go-version ./packaging/go-version
RUN test "$(go env GOVERSION)" = "go$(cat packaging/go-version)" && \
    go mod download && go mod verify
COPY cmd/vgw ./cmd/vgw
COPY internal ./internal
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o /out/vgw ./cmd/vgw

FROM debian:bookworm-slim@sha256:c67e92c8099ba22853ab4cfda7cfb494d253d6012ca82dee98ba8976772af018
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/vgw /usr/local/bin/vgw
COPY LICENSE /usr/share/doc/vgw/LICENSE
RUN mkdir -p /etc/voip-gateway /run/voip-gateway /var/lib/voip-gateway/byok-v1
LABEL org.opencontainers.image.title="VGW" \
      org.opencontainers.image.source="https://github.com/kugg/highchaparral"
USER nobody
ENTRYPOINT ["/usr/local/bin/vgw"]
