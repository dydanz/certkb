# SPDX-License-Identifier: AGPL-3.0-or-later
# Static, non-root certkb image. Build from the repo root:
#   docker build -f deploy/Dockerfile -t certkb .
# The database is not baked in. Seed a volume once (idempotent; re-run to update):
#   docker run --rm -v certkb-data:/data -e CERTKB_DSN=sqlite:/data/kb.db certkb seed --osv Go
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/certkb ./cmd/certkb
# Writable mount points owned by nonroot (65532). Docker copies this ownership
# into a new named volume on first mount; distroless has no shell to mkdir later.
RUN mkdir -p /out/data /out/log

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/certkb /usr/local/bin/certkb
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/log /var/log/certkb
COPY knowledge /srv/certkb/knowledge
COPY LICENSE LICENSE-docs NOTICE SECURITY.md /usr/share/doc/certkb/
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/certkb"]
CMD ["serve", "--transport", "http", "--addr", "0.0.0.0:8080", "--tokens", "/run/secrets/certkb_tokens", "--audit", "/var/log/certkb/audit.jsonl"]
