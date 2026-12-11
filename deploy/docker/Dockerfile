# sipstack images (PKG-003, PKG-004, D-55, D-58 ②): one image per process,
# built from the repository root:
#   deploy/docker/build.sh            (sets VERSION, COMMIT, DATE from git)
#   docker build -f deploy/docker/Dockerfile --target vbgw .
# The run stage is distroless static nonroot (UID 65532, no shell).

# base images by digest (security review S4); change tag and digest together
ARG GO_IMAGE=golang:1.26.1-bookworm@sha256:ab3d6955bbc813a0f3fdf220c1d817dd89c0b3f283777db8ece4a32fe7858edd
ARG RUN_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=devel
ARG COMMIT=unknown
ARG DATE=unknown
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
# -buildvcs=false: the context has no .git; the version comes from the
# arguments, and the date is the commit time, so the same commit builds the
# same bytes (PKG-010)
RUN go build -buildvcs=false \
      -ldflags "-s -w -buildid= -X sipstack/internal/buildinfo.Version=${VERSION} -X sipstack/internal/buildinfo.Commit=${COMMIT} -X sipstack/internal/buildinfo.Date=${DATE}" \
      -o /out/ ./cmd/vbgw ./cmd/vbgw-media ./cmd/sipproxy

FROM ${RUN_IMAGE} AS base
ARG VERSION=devel
ARG COMMIT=unknown
ARG DATE=unknown
LABEL org.opencontainers.image.source="https://github.com/kchul199/sipstack" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${DATE}" \
      org.opencontainers.image.licenses="NOASSERTION"
USER 65532:65532

# vbgw: SIP signalling and the B2BUA. 5060 UDP/TCP SIP, 5061 TLS, 9090 admin
# (bind it to the management network). Arguments are the command.
FROM base AS vbgw
LABEL org.opencontainers.image.title="sipstack-vbgw"
COPY --from=build /out/vbgw /usr/local/bin/vbgw
EXPOSE 5060/udp 5060/tcp 5061/tcp
ENTRYPOINT ["/usr/local/bin/vbgw"]

# vbgw-media: RTP, SRTP, DTLS and the bot engine link. 7070 mctl; the RTP
# range is -rtp-min..-rtp-max (publish it, or run with host networking).
FROM base AS vbgw-media
LABEL org.opencontainers.image.title="sipstack-vbgw-media"
COPY --from=build /out/vbgw-media /usr/local/bin/vbgw-media
EXPOSE 7070/tcp
ENTRYPOINT ["/usr/local/bin/vbgw-media"]

# sipproxy: the SIP proxy and SBC.
FROM base AS sipproxy
LABEL org.opencontainers.image.title="sipstack-sipproxy"
COPY --from=build /out/sipproxy /usr/local/bin/sipproxy
EXPOSE 5060/udp 5060/tcp
ENTRYPOINT ["/usr/local/bin/sipproxy"]
