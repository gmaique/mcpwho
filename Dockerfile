# syntax=docker/dockerfile:1

FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/gmaique/mcpwho/internal/cli.Version=${VERSION}" \
    -o /out/mcpwho ./cmd/mcpwho

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mcpwho /usr/local/bin/mcpwho
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mcpwho"]
CMD ["serve", "--config", "/etc/mcpwho/mcpwho.yaml"]
