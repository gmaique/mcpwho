# syntax=docker/dockerfile:1

# The compiler runs on the build machine and cross-compiles for the target, so
# an image for another architecture needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.25 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/gmaique/mcpwho/internal/cli.Version=${VERSION}" \
    -o /out/mcpwho ./cmd/mcpwho

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mcpwho /usr/local/bin/mcpwho
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mcpwho"]
CMD ["serve", "--config", "/etc/mcpwho/mcpwho.yaml"]
