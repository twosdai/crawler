# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.24.13-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/ ./cmd/...

FROM debian:bookworm-slim
COPY --from=build /out/ /usr/local/bin/
ENTRYPOINT ["bash", "-ec", "exec \"$0\" \"$@\" > >(tee -a \"/var/log/crawler/crawler-${0##*/}.jsonl\") 2>&1"]
