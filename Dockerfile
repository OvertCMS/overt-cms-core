# syntax=docker/dockerfile:1.7

FROM golang:1.27-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS builder

WORKDIR /src

# Download dependencies first so code edits never invalidate module downloads.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# Pre-create the runtime data directory in its own invariant layer.
RUN mkdir -p /out/data/media && chmod 0700 /out/data /out/data/media

# Copy only build-relevant Go packages (excludes docs, specs, compose, and tests via .dockerignore).
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=0.1.0-dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    MODULE_PATH="$(go list -m)" && \
    CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X ${MODULE_PATH}/internal/core.Version=${VERSION}" \
    -o /out/overtcms \
    ./cmd/overtcms

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="OvertCMS Core" \
      org.opencontainers.image.description="Pure-Go, single-binary headless CMS built for the agentic era." \
      org.opencontainers.image.url="https://overtcms.com" \
      org.opencontainers.image.documentation="https://docs.overtcms.com" \
      org.opencontainers.image.source="https://github.com/OvertCMS/overt-cms-core" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /data
ENV OVERTCMS_DB_DSN=/data/overtcms.db \
    OVERTCMS_MEDIA_LOCAL_DIR=/data/media

# Place invariant /data and /licenses layers before the changing binary for optimal registry layer reuse.
COPY --from=builder --chown=65532:65532 /out/data /data
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.txt /licenses/
COPY --from=builder /out/overtcms /overtcms

EXPOSE 8080

USER nonroot:nonroot

ENTRYPOINT ["/overtcms"]
CMD ["serve"]
