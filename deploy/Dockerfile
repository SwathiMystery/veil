# veil: one static binary, distroless runtime (docs/SPEC.md section 12).
#
#   docker build -t veil .
#   docker run --rm -it -v veil-data:/data veil init
#   docker run -d --name veil -v veil-data:/data -p 127.0.0.1:8787:8787 veil
#
# The image has no shell. Every setting is an environment variable
# (VEIL_LISTEN, VEIL_PUBLIC_URL, VEIL_INSECURE, ...) or a flag after "serve".

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/SwathiMystery/veil/internal/version.Version=${VERSION} -X github.com/SwathiMystery/veil/internal/version.Commit=${COMMIT}" \
    -o /out/veil ./cmd/veil

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/veil /veil
USER 65532:65532
VOLUME /data
# 8787 HTTP(S) API and UI, 2525 inbound SMTP (map host 25 to it), 587 submission (next release).
EXPOSE 8787 2525 587
ENV GOMEMLIMIT=128MiB \
    VEIL_DATA=/data \
    VEIL_LISTEN=0.0.0.0:8787
ENTRYPOINT ["/veil"]
CMD ["serve"]
