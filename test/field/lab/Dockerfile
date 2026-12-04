# echobot, vbgw(시그널링), vbgw-media(미디어), 시험용 봇 엔진, sipproxy 를 컨테이너용으로 빌드한다 (빌드 컨텍스트는 저장소 루트)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/echobot ./cmd/echobot \
 && CGO_ENABLED=0 go build -trimpath -o /out/vbgw ./cmd/vbgw \
 && CGO_ENABLED=0 go build -trimpath -o /out/vbgw-media ./cmd/vbgw-media \
 && CGO_ENABLED=0 go build -trimpath -o /out/botengine ./test/botengine/cmd/botengine \
 && CGO_ENABLED=0 go build -trimpath -o /out/sipproxy ./cmd/sipproxy \
 && CGO_ENABLED=0 go build -trimpath -o /out/mkcert ./tools/mkcert

FROM alpine:3.20
COPY --from=build /out/echobot /out/vbgw /out/vbgw-media /out/botengine /out/sipproxy /out/mkcert /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/echobot"]
