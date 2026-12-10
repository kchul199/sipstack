# 브라우저로 SIP over WebSocket 확인하기 (WSK-013, ICE-017, DTL-010)

`index.html`은 JsSIP로 echobot이나 vbgw에 WebSocket으로 INVITE를 보내는 시험 페이지다(D-22: 시험 도구이며 제품에 들어가지 않는다).

## 지금 상태 (2026-12-10, M6 S4)

DTLS-SRTP가 들어왔다(`vbgw -dtls accept`, echobot `-dtls accept`가 기본). 12/10 이 Mac에서 헤드리스 Chrome 159로 echobot에 `#url=wss://127.0.0.1:5295&target=sip:echo@127.0.0.1&auto=10&tone=1`로 걸었다. 페이지 로그는 `sending INVITE`, `progress 180`, `accepted 200`, `confirmed`, `ice connected`, `peer connection connected`(DTLS 완료), `ended` 순서였다. 소리 확인과 캡처(DTL-010)와 vbgw 봇 경로는 사용자 랩에서 한다.

## 이전 상태 (2026-12-09, D-56)

브라우저(Chrome)는 음성을 `UDP/TLS/RTP/SAVPF`(DTLS-SRTP)로만 제안한다. 우리는 `RTP/AVP`와 `RTP/SAVP`만 받으므로 echobot과 vbgw는 **488**로 거절한다. vbgw 로그의 원인은 `sdp: media protocol UDP/TLS/RTP/SAVPF not supported`다. WSS 신호(INVITE, 100, 180, 488, ACK)까지는 오간다.

그래서 WSK-013(대화 성립)과 ICE-017(ICE 경로 확정)은 DTLS-SRTP(M6 S4, DTL-001~010)가 들어온 뒤 DTL-010과 같은 실행으로 닫는다.

## 절차

1. 인증서를 만든다: `go run ./tools/mkcert -dir /tmp/c -ca`, `go run ./tools/mkcert -dir /tmp/c -name server -san 127.0.0.1,localhost`.
2. 브라우저가 `/tmp/c/ca.pem`을 신뢰하게 한다(또는 `https://127.0.0.1:5295`에 한 번 접속해 예외를 허용한다).
3. echobot이나 vbgw를 띄운다. 미디어 주소(`-media-ip`)는 브라우저가 닿는 주소(Mac의 LAN 주소)로 준다.
   - echobot: `./echobot -listen 127.0.0.1:5360 -media-ip <LAN IP> -wss-listen 127.0.0.1:5295 -tls-cert /tmp/c/server.pem -tls-key /tmp/c/server-key.pem -ws-origins http://localhost:8000`
   - vbgw(봇): `vbgw-media -listen 127.0.0.1:7074 -media-ip <LAN IP> -bot ws://…`를 먼저 띄우고, `vbgw -listen 127.0.0.1:5361 -media 127.0.0.1:7074 -bot -ice -wss-listen 127.0.0.1:5296 -tls-cert … -tls-key … -ws-origins http://localhost:8000`
4. 페이지를 로컬 웹 서버로 연다: `python3 -m http.server -d test/webrtc --bind 127.0.0.1 8000`, 그다음 `http://localhost:8000`.
5. Call을 누른다. 대화가 성립하면 로그에 `connected`, `sending INVITE`, `accepted 200`, `confirmed`, `ice checking`, `ice connected`가 보인다. Hang up을 누르면 `ended`가 보여야 한다.

페이지 주소 뒤 `#`로 값을 줄 수 있다(헤드리스 실행용).

| 값 | 뜻 |
| --- | --- |
| `url=wss://127.0.0.1:5296` | WebSocket 주소 |
| `target=sip:7100@127.0.0.1` | 거는 대상 |
| `auto=6` | 열리자마자 걸고 6초 뒤 끊는다 |
| `tone=1` | 마이크 대신 WebAudio 440 Hz 톤을 보낸다. 헤드리스 Chrome의 getUserMedia는 macOS에서 끝나지 않는다 |
| `debug=1` | JsSIP 자체 추적을 콘솔로 |

모든 로그 줄은 콘솔에도 `webcheck:`로 찍힌다. 헤드리스 Chrome은 `--use-fake-ui-for-media-stream --ignore-certificate-errors`로 띄우고, 콘솔은 DevTools 프로토콜(`Runtime.consoleAPICalled`)로 받는다.

## 불러오는 라이브러리

JsSIP 3.10.1은 npm에 `dist/` 빌드가 없다. 그래서 jsDelivr의 ES 모듈 빌드(`jssip@3.10.1/+esm`)를 쓴다. jsDelivr는 의존 모듈 `sdp-transform@2.14.1`의 ES 모듈을 만들지 못한다(404). 그 하나만 import map으로 esm.sh의 같은 버전을 쓴다. 인터넷 연결이 필요하다.

## 합격 (DTLS-SRTP가 들어온 뒤)

- WSK-013: 브라우저 로그에 위 순서, 서버 로그에 WS 연결과 INVITE, 200, ACK, BYE.
- ICE-017: 브라우저 로그 `ice connected`, 서버 쪽 지명된 경로(USE-CANDIDATE 점검에 대한 성공 응답).
- DTL-010: 양방향 소리, 캡처에 평문 RTP 0건.
