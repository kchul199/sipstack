# M6 검토: RFC 준수

- 대상: `git diff ea0b582 aeea641` (main `aeea641`)
- 관점: RFC 준수 (DTLS 1.2, DTLS-SRTP SDP, SRT-026 재키, S3 시그널링 항목)
- 방법: 코드와 RFC 절 대조, 임시 시험으로 재현(시험 파일은 남기지 않았다)

## 판정

**조건부 통과.** P0 없음. P1 3건은 릴리스 전에 고친다. 셋 다 DTLS 핸드셰이크에서 생긴다. 패킷 하나만 잃거나, 위조 평문 경보 하나가 오거나, 조각난 ClientHello가 오면 통화가 끝난다. 브라우저 랩(DTL-010)은 손실 없는 경로에서 HelloVerifyRequest를 쓰지 않는 Chrome과 했기 때문에 이 경우들을 겪지 않았다.

| 심각도 | 개수 |
|---|---|
| P0 | 0 |
| P1 | 3 |
| P2 | 11 |

## 확인 범위

- `dtls/`: record.go, handshake.go, server.go, conn.go, messages.go, crypto.go (RFC 6347, 5246, 5288, 7627, 5746, 5764, 5705, 7983, 8422, 8122)
- `sdp/dtls.go`, `sdp/oan.go`의 Answer 변경, `sdp/testdata/chrome-offer.sdp`로 만든 실제 답 (RFC 5763, 8842, 8122, 8843, 5761, 4585, 4145, 3264)
- `b2b/rekey.go` (RFC 4568 §7.1.4, RFC 3711 §9.2, RFC 3264 §8)
- `ua/redirect.go`, `ua/uac_response.go` (RFC 3261 §8.1.3.4, §21.3), `syntax/reason.go` (RFC 3326), `b2b/diversion.go` (RFC 7044, 5806, 4458), `ua/multipart.go` (RFC 5621, 2046, 3261 §21.4.13), `sdp/sdp.go`의 G.722 (RFC 3551), `ua/register.go`의 Backoff와 Retry-After (RFC 5626 §4.5, RFC 3261 §20.33)
- 상호 운용 정황: `mediasrv/server.go` applyDTLS, `cmd/echobot/main.go` applySecure, `docs/evidence.md` DTL-010

## 지적

### P1

| ID | 심각도 | 파일:줄 | RFC 절 | 내용 |
|---|---|---|---|---|
| R1 | P1 | `dtls/handshake.go:114` | RFC 6347 §4.2.2, §4.2.4 | 클라이언트는 기대하는 message_seq를 처음 받은 조각의 값으로 정한다. HelloVerifyRequest를 보내지 않는 서버는 ServerHello를 message_seq 0으로 보낸다. BoringSSL(Chrome)과 `-listen` 없는 OpenSSL이 그렇다. flight 4의 첫 데이터그램(ServerHello)을 잃거나 순서가 뒤바뀌면 Certificate(seq 1)가 기준이 된다. 그러면 Certificate를 `cWaitHello`에서 처리하게 되어 handshake_failure로 끝난다. 그 뒤에 오는 ServerHello 재전송은 "지난 비행"으로 처리된다. RFC는 이 경우 버퍼에 두거나 재전송을 기다리라고 한다 |
| R2 | P1 | `dtls/handshake.go:38-40, 64-75` | RFC 6347 §4.1 (이전 epoch 레코드는 버린다, SHOULD), §4.1.2.7 | epoch 1이 성립한 뒤에도 epoch 0의 평문 경보를 그대로 받는다. 인증되지 않은 `fatal`이나 `close_notify` 레코드 하나로 연관이 끝나고 SRTP가 멈춘다(DTL-015 경로로 통화 종료). 이 레코드는 13바이트 헤더와 2바이트 본문이면 된다. 출발지를 위조할 수 있는 공격자라면 레코드 하나로 통화를 끊을 수 있다 |
| R3 | P1 | `dtls/handshake.go:96-108` | RFC 6347 §4.2.3 (어떤 핸드셰이크 메시지든 조각을 재조립해야 한다) | 서버는 `off == 0 && n == total`인 ClientHello만 처리한다. 조각난 ClientHello는 `fragment`를 거쳐 `serverMessage`로 가는데, `sWaitHello`에는 처리하는 분기가 없어서 handshake_failure가 난다. ClientHello가 MTU보다 커지면 조각난다. 확장이 많은 클라이언트나 PQ 키 공유를 싣는 DTLS 1.3 ClientHello(1.2로 내려와도 크기는 그대로)가 그렇다 |

**R1 재현.** 우리 서버의 flight 4에서 message_seq를 1씩 줄여 HVR 없는 서버를 흉내 냈다. 순서대로 넣으면 `cWaitFinished`까지 간다. 첫 데이터그램을 빼고 넣으면 `state 12(stFailed) err dtls: handshake failure recvSeq 2`가 된다.

Before (`dtls/conn.go` Start):
```go
	c.st = cWaitHello
	c.sendClientHello()
	return c.sendFlight(now)
```
After: 서버의 첫 메시지는 항상 message_seq 0이다(RFC 6347 §4.2.2).
```go
	c.st = cWaitHello
	c.recvSeq, c.recvInit = 0, true // the server's first message (HelloVerifyRequest or ServerHello) is message_seq 0
	c.sendClientHello()
	return c.sendFlight(now)
```
`TestHandshakeLossReorderDuplicate`에 "서버가 HVR 없이 시작하고 첫 데이터그램을 잃는다" 경우를 더한다. 우리 서버는 늘 HVR을 보내므로 지금 시험은 이 경로를 지나지 않는다.

**R2 재현.** 핸드셰이크를 마친 뒤 `appendPlain(nil, ctAlert, 99, {2, 40})`을 클라이언트에 넣으면 `done=false err=dtls: peer alert 40`이 된다. 서버에 `{1, 0}`을 넣으면 `ErrClosed`가 된다.

Before (`dtls/handshake.go` record):
```go
	switch r.typ {
	case ctHandshake:
		return c.handshakeRecord(r, body, from, now)
	case ctAlert:
		return c.alertRecord(body), false
	}
```
After: 평문 핸드셰이크 레코드는 계속 받는다. 서버는 이것으로 클라이언트의 flight 5 재전송을 알아채야 한다. 평문 경보는 상대가 epoch 1로 넘어간 뒤에는 버린다.
```go
	case ctAlert:
		if r.epoch == 0 && c.st == stDone {
			return nil, false // unauthenticated alert after the epoch change (RFC 6347 §4.1)
		}
		return c.alertRecord(body), false
```

**R3 재현.** 클라이언트를 `MTU: 100`으로 두면 ClientHello가 데이터그램 2개로 나뉜다. 서버 결과는 `0 out, state 6` 다음에 `1 out, err dtls: handshake failure`다.

Before (`dtls/handshake.go:96`):
```go
		if c.st == sWaitHello && typ == hsClientHello && off == 0 && n == total {
			if out := c.clientHello(r, seq, frag, from, now); out != nil || c.st != sWaitHello {
```
After: `sWaitHello`의 ClientHello 조각은 작은 임시 버퍼(최대 `maxMessage`)에 모은다. 메시지가 완성되면 같은 `clientHello` 경로로 넘긴다. 쿠키를 확인하기 전에 만드는 상태가 버퍼 하나로 정해지므로 DTL-014의 상태 없음 원칙에서 크게 벗어나지 않는다.
```go
		if c.st == sWaitHello && typ == hsClientHello {
			whole, ok := c.helloFragment(total, off, frag) // bounded, reset on each new total
			if !ok {
				continue
			}
			if out := c.clientHello(r, seq, whole, from, now); out != nil || c.st != sWaitHello {
```

### P2

| ID | 심각도 | 파일:줄 | RFC 절 | 내용 |
|---|---|---|---|---|
| R4 | P2 | `dtls/server.go:59-61` | RFC 5764 §4.1.3 | 클라이언트가 비어 있지 않은 srtp_mki를 보내면 서버가 handshake_failure로 끝낸다. RFC는 "같은 MKI로 답한다" 또는 "빈 MKI를 돌려 쓰지 않음을 알린다" 가운데 하나를 요구한다. 클라이언트 쪽(`handshake.go` serverHello)에서 서버가 다른 MKI를 돌려줄 때는 illegal_parameter(47)를 보내야 하는데(SHOULD), 지금은 40을 보낸다 |
| R5 | P2 | `dtls/handshake.go:156-157`, 재현 시험 | RFC 5746 §4.4, RFC 5246 §7.4.1.2 | 서버 역할에서 완료 뒤 epoch 1로 새 ClientHello가 오면 handshake_failure로 연관이 끝난다(재현: `done=false out=1 err=handshake failure`). DTL-013은 이 요청을 "받지 않는다"(무시)고 한다. RFC는 거절할 때 경고 `no_renegotiation`(100)을 보내도록 한다. `TestNoRenegotiation`은 클라이언트 쪽만 본다 |
| R6 | P2 | `dtls/messages.go:228` | RFC 5746 §3.3 | ClientHello에 SCSV와 빈 `renegotiation_info` 확장을 둘 다 넣는다. RFC는 둘 다 넣는 것을 NOT RECOMMENDED로 둔다 |
| R7 | P2 | `dtls/messages.go:299-301` | RFC 5246 §7.4.1.4, RFC 5746 §3.6, RFC 8422 §5.2 | ServerHello에 `renegotiation_info`와 `ec_point_formats`를 늘 넣는다. 클라이언트가 그 확장(또는 SCSV)을 보내지 않았으면 넣으면 안 된다. 주요 브라우저는 둘 다 보내므로 실제 영향은 거의 없다 |
| R8 | P2 | `dtls/server.go:30-31`, `messages.go:367` | RFC 6347 §4.2.1 | HelloVerifyRequest의 server_version은 협상할 버전과 상관없이 DTLS 1.0(`fe ff`)을 쓰는 것이 SHOULD다. 지금은 `fe fd`를 쓴다 |
| R9 | P2 | `sdp/dtls.go:55-68`, `92-121` | RFC 8842 §5.3, §5.5 | re-offer에서 역할을 유지하는 근거가 "actpass면 늘 active"뿐이다. 처음 협상에서 우리가 passive였는데 상대가 actpass로 다시 제안하면 우리는 active로 답한다. 그러면 역할이 바뀌어 새 연관이 생긴다(§5.3: 답은 기존 역할을 바꾸지 않는 값이어야 한다). `a=tls-id`도 내지 않는다(§5.3 MUST). Chrome과 Firefox는 늘 actpass로 제안하므로 지금 경로에서는 드러나지 않는다 |
| R10 | P2 | `b2b/rekey.go:38-39` | RFC 3264 §8 (m= 개수와 순서 유지), §8.4 | 재키 re-offer를 `sdp.NewOffer`로 새로 만들어 m=가 하나뿐이다. 처음 세션에 m=가 둘 이상 있었다면(예: video 거절 port 0, audio 둘째) m= 개수가 줄고 audio가 0번 자리로 간다. 상대는 488로 거절하거나 스트림을 잘못 짝짓는다. `c.Dir = cur.dir`의 `cur.dir`은 상대 SDP의 방향이다(`streamOf(remote)`). 그래서 상대가 우리를 보류했을 때(상대 sendonly) 재키 제안이 sendonly가 되어 방향이 뒤집힌다 |
| R11 | P2 | `b2b/rekey.go:63-80` | RFC 3711 §9.2, RFC 3261 §14.1 | ① 경고가 수신 문맥에서 났는데 상대가 같은 키로 답하면 그 방향은 상한을 피하지 못한다. 그래도 성공으로 처리한다. ② 491을 받으면 다시 시도하지 않는다. 다음 경고를 기다리는데 SRT-008의 경고는 한 번만 오른다. 그래서 491 한 번이면 키가 상한까지 간다. 실제 상한(2^48, 2^31)에는 통화 중에 거의 닿지 않으므로 P2다 |
| R12 | P2 | `ua/uac_response.go:109` | RFC 3261 §21.3.5, §21.3.7 | 3xx 전부에 같은 다시 걸기를 한다. 305 Use Proxy의 Contact는 경유할 프록시이지 새 Request-URI가 아니다. 380 Alternative Service는 대안을 본문에 적는다. 둘 다 Contact로 R-URI를 바꾸면 틀린 동작이 된다 |
| R13 | P2 | `ua/register.go:484` | RFC 5626 §4.5 | `W = min(max, base × 2^실패수)`인데 코드는 `2^(n-1)`이다. 첫 실패의 대기가 RFC는 30~60초, 코드는 15~30초다. 모든 단계에서 절반이다. RFC는 이 시간 "이상 기다려야 한다(MUST)"고 한다. `TestRegisterBackoff`가 15초를 기대값으로 고정해 두었다 |
| R14 | P2 | `b2b/diversion.go:35-41`, `ua/multipart.go:53-73` | RFC 7044 §9, §10.3; RFC 5621 §9.1 | ① History-Info 항목이 두 개 이상이면 전환으로 본다. 그런데 등록기의 AOR→Contact 바꿈(`rc` 태그)도 항목을 더한다. 전환이 없었는데 `diverted_from`이 채워진다. 전환은 `cause` URI 파라미터나 `mp` 태그로 판단해야 한다. ② `Content-Disposition: ...;handling=required`인 모르는 부분(ISUP)이 있어도 받는다. RFC는 이때 415를 요구한다. SIP-I를 받으려고 일부러 벗어나는 것이면 D-번호로 남긴다 |

#### P2 수정 예시

R4 (`dtls/server.go`):
```go
// Before
	if len(m.ext.srtpMKI) != 0 {
		return errHandshake
	}
// After: we answer with an empty MKI, which tells the client we do not use it (RFC 5764 §4.1.3)
	// (marshalServerHello already sends an empty srtp_mki)
```
클라이언트 쪽(`handshake.go` serverHello): `len(m.ext.srtpMKI) != 0`이면 `errIllegalParam`을 돌려 `alertIllegalParam`으로 보낸다.

R5 (`dtls/handshake.go` handshakeRecord):
```go
// Before
	if c.st == stDone && r.epoch == 1 && c.cfg.Role == Client {
		return nil, false
	}
// After
	if c.st == stDone && r.epoch == 1 {
		if c.cfg.Role == Server && len(b) > 0 && b[0] == hsClientHello {
			return [][]byte{c.alert(100, 1)}, false // no_renegotiation, warning (RFC 5746 §4.4)
		}
		if c.cfg.Role == Client {
			return nil, false
		}
	}
```
(서버의 Finished 재전송 감지가 이 분기 뒤에 있으므로 ClientHello만 거른다.)

R6 (`dtls/messages.go:228`):
```go
// Before
		return put16(put16(b, suiteECDHEECDSAAES128GCM), scsvRenegotiation)
// After: the empty renegotiation_info extension is enough (RFC 5746 §3.3)
		return put16(b, suiteECDHEECDSAAES128GCM)
```

R7 (`dtls/messages.go` marshalServerHello): `ems`와 같은 방식으로 `reneg`, `points` 인자를 받는다. `m.ext.reneg || has16(m.suites, scsvRenegotiation)`일 때와 `m.ext.hasPoints`일 때만 해당 확장을 넣는다.

R8 (`dtls/messages.go`):
```go
// Before
	b := put16(nil, verDTLS12)
// After
	b := put16(nil, 0xfeff) // DTLS 1.0 in HelloVerifyRequest (RFC 6347 §4.2.1)
```

R9 (`sdp/dtls.go`): `answerSetup`에 이전 역할을 넘긴다.
```go
// After
func answerSetup(offer string, present bool, prev string) (string, bool) {
	if strings.EqualFold(offer, "actpass") && (prev == "active" || prev == "passive") {
		return prev, true // keep the negotiated roles (RFC 8842 §5.3)
	}
	...
```
`prev`는 `Negotiator.Local()`에 있는 우리 a=setup이다. tls-id는 상대가 보내면 같은 값(연관 유지)이나 새 값(새 연관)으로 답한다.

R10 (`b2b/rekey.go`):
```go
// Before
	c.Dir = cur.dir
	offer := sdp.NewOffer(c, 0, 0)
// After: the last local description with the new key, same m= lines (RFC 3264 §8)
	offer := sdp.WithCrypto(sd.neg.Local(), c.SRTPKey) // Clone, replace a=crypto keys on the live audio m=
```
방향은 우리 직전 기술에 이미 있으므로 따로 정하지 않는다. 꼭 정해야 하면 `sd.neg.Local().Direction(lm)`을 쓴다.

R11 (`b2b/rekey.go` rekeyDone):
```go
// After
	if code == 491 {
		sd.neg.Rollback()
		b.afterRandom(2100*time.Millisecond, 4000*time.Millisecond, func() { b.rekey(st, sd.mid) }) // RFC 3261 §14.1
		return
	}
	...
	if bytes.Equal(s.srtp.Rx, cur.srtp.Rx) && rxWarned {
		b.Stats.RekeyFailed.Add(1) // the peer kept its key: our receive side is still near its limit
	}
```

R12 (`ua/uac_response.go:109`):
```go
// Before
	if retryable && code >= 300 && code < 400 && u.redirect(c, resp) {
// After: only the codes whose Contact is a new target
	if retryable && (code == 300 || code == 301 || code == 302) && u.redirect(c, resp) {
```

R13 (`ua/register.go:484`):
```go
// Before
	w := float64(min) * math.Pow(2, float64(n-1))
// After (RFC 5626 §4.5: three failures with a 30 s base give 240 s)
	w := float64(min) * math.Pow(2, float64(n))
```
`TestRegisterBackoff`의 기대값(n=1 → 30초)도 고친다.

R14 ①(`b2b/diversion.go`):
```go
// Before
	if len(hi) < 2 {
		return "", ""
	}
	if p, ok := hi[1].URI.Param("cause"); ok {
// After: a diversion is an entry with a cause (RFC 4458) or the mp tag (RFC 7044 §9)
	for i := 1; i < len(hi); i++ {
		if p, ok := hi[i].URI.Param("cause"); ok || hasParam(hi[i].Params, "mp") {
			return hi[0].URI.User, p.Value
		}
	}
	return "", ""
```

## 준수 확인 목록

**DTLS 1.2 (`dtls/`)**
- 레코드 헤더 13바이트, 48비트 시퀀스, 데이터그램 하나에 레코드 여러 개(RFC 6347 §4.1, §4.1.1)
- 재전송할 때 레코드 시퀀스를 새로 쓴다. 메시지 단위로 다시 부호화한다(§4.2.4)
- 타이머: 처음 1초, 두 배씩, 최대 60초(§4.2.4.1). 서버의 마지막 비행은 타이머 없이 두고, 클라이언트가 flight 5를 다시 보낼 때 응답한다(§4.2.4 그림 2)
- 조각 나누기와 재조립(ClientHello 제외, R3), 전체 메시지 하나로 본 transcript(§4.2.6), `maxAhead`·64 KB 상한
- HelloVerifyRequest: ClientHello의 레코드 시퀀스를 그대로 쓴다. HMAC 쿠키로 상태를 남기지 않는다. 첫 ClientHello와 HVR은 Finished 해시에서 뺀다. 서버의 다음 message_seq는 1이다(§4.2.1, §4.2.2)
- 재생 창 64(§4.1.2.6), 인증 실패 레코드는 상태를 바꾸지 않고 버린다(§4.1.2.7)
- AES-128-GCM: nonce = salt(4) ‖ epoch ‖ seq, AAD = seq_num ‖ type ‖ version ‖ 평문 길이(RFC 5288 §3, RFC 5246 §6.2.3.3, RFC 6347 §4.1.2.1)
- 키 블록 40바이트의 순서(client key, server key, client IV, server IV)(RFC 5246 §6.3)
- PRF SHA-256(RFC 5246 §5, 벡터 시험), Finished verify_data 12바이트와 레이블, Finished는 epoch 1에서만 받는다
- EMS: session_hash는 ClientKeyExchange까지(RFC 7627 §3, §4). 상대가 보내지 않으면 계속한다(§5.3 MAY, D-57)
- 빈 renegotiation_info, 받은 값이 비어 있지 않으면 거절(RFC 5746 §3.4, §3.6). 압축 null만 쓰고 재개는 하지 않는다
- 반복 확장 거절, 모르는 확장 무시(RFC 5246 §7.4.1.4)
- ServerKeyExchange 서명 범위(client_random ‖ server_random ‖ params), CertificateVerify(handshake_messages)(RFC 8422 §5.4, RFC 5246 §7.4.8)
- use_srtp: 서버는 클라이언트 목록에서 하나를 고른다. 공통이 없으면 handshake_failure를 보낸다. 클라이언트는 하나만 받는다(RFC 5764 §4.1.1, §4.1.2)
- exporter `EXTRACTOR-dtls_srtp`, 60바이트, client key ‖ server key ‖ client salt ‖ server salt(RFC 5764 §4.2, RFC 5705 §4, OpenSSL 교차 확인 DTL-023)
- 다중화 0~3, 20~63, 128~191, 나머지는 버린다(RFC 7983 §7)
- 지문 sha-256·384·512, 대소문자 무관, 상수 시간 비교(RFC 8122 §5)
- close_notify는 warning, 치명 경보를 받으면 끝낸다(RFC 5246 §7.2)

**SDP**
- Chrome 제안에 대한 답: 같은 proto, 미디어 단위 fingerprint, `setup:active`, `rtcp-mux`, `mid:0`, 세션 단위 `group:BUNDLE 0`, crypto 없음, rtcp-fb·extmap·ssrc·msid 없음, PCMU·PCMA, telephone-event 126/8000 선택(48000은 고르지 않음), opus 제외
- 단일 m= BUNDLE 답, 거절한 m=는 group에서 뺀다(RFC 8843 §7.3)
- a=setup 표(actpass·passive → active, active → passive, 없음 → passive, holdconn → 거절)(RFC 4145 §4, RFC 5763 §5)
- fingerprint는 미디어 단위가 세션 단위보다 우선(RFC 8122 §5)
- rtcp-mux 답(RFC 5761 §5.1.1). SAVPF 답에 rtcp-fb를 넣지 않아도 된다(RFC 4585 §4.2)
- 지문과 역할이 같으면 연관을 유지한다. ICE 재시작만으로는 새 연관을 만들지 않는다(RFC 8842 §3, §4)
- G.722 PT 9, `G722/8000`(RFC 3551 §4.5.2 표 4)

**시그널링 (S3)**
- 3xx: 같은 Call-ID·From 태그·To, 새 CSeq·branch, q 순서, 시도한 URI와 sips→sip 낮춤은 건너뛴다, 3번 상한(RFC 3261 §8.1.3.4, §26.4). 305와 380은 R12
- Reason `Q.850;cause=N` 파싱: 따옴표 안의 구분자와 범위 1~127 처리(RFC 3326 §2)
- Diversion은 마지막 항목이 원래 착신(RFC 5806: 최신이 앞)
- multipart/mixed에서 첫 application/sdp 부분을 꺼낸다. 경계 70자, 닫는 구분자를 확인한다. 부분에 Content-Type이 없으면 text/plain으로 본다(RFC 2046 §5.1.1, §5.1.3)
- 415에 `Accept: application/sdp`를 붙인다(RFC 3261 §21.4.13)
- Retry-After: 앞의 초만 읽고 comment와 파라미터는 무시한다. 계산한 대기보다 길 때만 늘린다(RFC 3261 §20.33, RFC 5626 §4.5). 최대 30분 뒤 15~30분 반복. 지수 계산은 R13
