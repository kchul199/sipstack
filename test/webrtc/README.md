# 브라우저로 SIP over WebSocket 확인하기 (WSK-013)

`index.html`은 JsSIP로 echobot이나 vbgw에 WebSocket으로 INVITE를 보내는 시험 페이지다(D-22: 시험 도구이며 제품에 들어가지 않는다).

## 절차

1. 인증서를 만든다: `go run ./tools/mkcert -dir /tmp/c -ca`, `go run ./tools/mkcert -dir /tmp/c -name server -san 127.0.0.1,localhost`.
2. 브라우저가 `/tmp/c/ca.pem`을 신뢰하게 한다(또는 `https://127.0.0.1:5295`에 한 번 접속해 예외를 허용한다).
3. echobot을 띄운다:
   `./echobot -listen 127.0.0.1:5060 -media-ip 127.0.0.1 -wss-listen 127.0.0.1:5295 -tls-cert /tmp/c/server.pem -tls-key /tmp/c/server-key.pem -ws-origins '*'`
   vbgw는 `-wss-listen`, `-tls-cert`, `-tls-key`, `-ws-origins`를 같은 방식으로 준다(봇 모드는 `-bot`).
4. `index.html`을 로컬 웹 서버로 연다(`python3 -m http.server -d test/webrtc 8000`, 그다음 `http://localhost:8000`). `-ws-origins`에 `http://localhost:8000`을 넣어도 된다.
5. Call을 누른다. 로그에 `connected`, `accepted 200`, `confirmed`가 보이면 신호가 성립한 것이다. Hang up을 누르면 `ended`가 보여야 한다.

## 합격

- 브라우저 로그: 위 순서, 서버 로그: WS 연결과 INVITE, BYE.
- 소리: 브라우저는 DTLS-SRTP와 ICE를 쓴다. DTLS-SRTP는 M6(F8, D-40)이므로 M5에서 소리는 기대하지 않는다. 신호 성립까지가 WSK-013의 범위다.
