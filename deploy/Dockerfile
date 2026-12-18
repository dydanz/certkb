# SPDX-License-Identifier: AGPL-3.0-or-later
# Static, non-root certkb image. Build from the repo root:
#   docker build -f deploy/Dockerfile -t certkb .
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/certkb ./cmd/certkb

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/certkb /usr/local/bin/certkb
COPY knowledge /srv/certkb/knowledge
COPY LICENSE LICENSE-docs NOTICE SECURITY.md /usr/share/doc/certkb/
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/certkb"]
CMD ["serve", "--transport", "http", "--addr", "0.0.0.0:8080", "--tokens", "/run/secrets/certkb_tokens", "--audit", "/var/log/certkb/audit.jsonl"]
