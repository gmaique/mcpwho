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
    -o /out/mcpwho ./cmd/mcpwho \
    && mkdir /out/state

# The stand-ins used by compose.yaml: a fake MCP server and a fake sign-in.
# Built only when asked for (--target fakes); the mcpwho image has neither.
FROM build AS fakes-build
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/fakemcp ./examples/fakemcp \
    && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/fakeidp ./examples/fakeidp

FROM gcr.io/distroless/static-debian12:nonroot AS fakes
COPY --from=fakes-build /out/fakemcp /out/fakeidp /usr/local/bin/
USER nonroot:nonroot

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mcpwho /usr/local/bin/mcpwho
# A directory the process can write to, for the audit log and login.state_file.
# A named volume mounted here takes this ownership.
COPY --from=build --chown=nonroot:nonroot /out/state /var/lib/mcpwho
WORKDIR /var/lib/mcpwho
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mcpwho"]
CMD ["serve", "--config", "/etc/mcpwho/mcpwho.yaml"]
