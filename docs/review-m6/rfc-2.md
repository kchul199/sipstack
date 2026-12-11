# M6 검토 — RFC 준수 (검토자 5인 중 RFC 관점)

- 대상: `git diff ea0b582 aeea641` (aeea641 체크아웃)
- 방법: 코드 읽기 + RFC 절 대조 + 임시 시험으로 재현(저장소에 남기지 않음)

## 판정

**불합격(P0 1건).** DTLS 1.2 코어(레코드, 키 일정, exporter, 쿠키, 재전송)는 RFC와 맞고 OpenSSL 교차 시험도 있다. 그러나 B 레그에서 시작한 re-INVITE(보류 등)가 브라우저 A 레그로 갈 때 DTLS-SRTP가 아닌 `RTP/AVP` 제안으로 나간다. 브라우저 통화에서 보류와 재개가 깨진다. R1을 고치면 합격으로 본다.

| 심각도 | 개수 |
|---|---|
| P0 | 1 |
| P1 | 1 |
| P2 | 7 |

## 확인 범위

- `dtls/`: record.go, crypto.go, conn.go, handshake.go, server.go, messages.go (RFC 6347, 5246, 5288, 7627, 5746, 5764, 7983, 8122, 8422)
- `media/dtls.go`(경로 고정, 상한, 종료), `mediasrv/server.go` applyDTLS
- `sdp/dtls.go`, `sdp/oan.go` diff, `sdp/testdata/chrome-offer.sdp` (RFC 5763, 8842, 8843, 5761, 4585, 4145, 8122)
- `b2b/rekey.go`, `b2b/indialog.go` 재제안 경로, `b2b/diversion.go` (RFC 4568 §7.1.4, RFC 3711 §9.2, RFC 3264 §8, RFC 5806, RFC 7044, RFC 4458)
- `ua/redirect.go`, `ua/uac_response.go`, `ua/multipart.go`, `ua/oan.go`, `ua/register.go`, `syntax/reason.go` (RFC 3261 §8.1.3.4, §21.3, §21.4.16, §20.33, RFC 3326, RFC 5621, RFC 2046 §5.1, RFC 5626 §4.5)
- G.722: `sdp/oan.go`, `sdp/sdp.go`, `media/rtp.go` 타임스탬프 간격 (RFC 3551 §4.5.2)

## 지적

### R1 (P0) B 레그의 re-INVITE가 DTLS 레그에 평문 RTP/AVP로 다시 제안된다

- 파일: `b2b/indialog.go:124-126` (`passReinvite`), 원인은 `sdp.NewOffer`(`sdp/oan.go:149`)가 `Caps.DTLS`를 보지 않는 것
- RFC: RFC 3264 §8(재제안은 기존 스트림을 유지), RFC 5763 §5·RFC 8842 §5.5(재제안에 `a=fingerprint`, `a=setup:actpass` 필요), RFC 8843 §7.2(`a=mid`, BUNDLE 그룹 유지)
- 내용: A 레그가 브라우저(`UDP/TLS/RTP/SAVPF`)이고 B 레그(상담원·트렁크)가 보류 re-INVITE를 보내면, A 레그로 가는 제안이 `m=audio … RTP/AVP 0 8 101`이 된다. `a=fingerprint`, `a=setup`, `a=mid`, `a=group:BUNDLE`이 모두 없다. 브라우저는 지문 없는 제안을 거절하므로(Chrome은 DTLS 없는 SDP를 받지 않는다) B에 488이 돌아가고 보류·재개가 실패한다. 상대가 받아 주더라도 `legOf`에서 `s.dtls == nil`이 되고 `mediasrv`가 `SetDTLS(nil)`를 실행해 DTLS 연관과 SRTP가 없어진다. `passReinvite`를 쓰는 다른 경로(재개, 방향 전달)도 같다. D-57 ①("우리가 DTLS를 제안하지 않는다")은 첫 제안 얘기다. 이미 DTLS로 협상된 레그의 재제안은 DTLS를 유지해야 한다.
- 재현: 임시 시험 `b2b/zz_rfc_scratch_test.go`에서 `newB2BWith(agent=true, ICE, DTLS)`로 Chrome 제안 호를 연결한 뒤, 상담원 쪽에서 `a=sendonly` re-INVITE를 보냈다. 발신자가 받은 INVITE 본문은 아래와 같다.
  ```
  m=audio 40002 RTP/AVP 0 8 101
  ...
  a=sendonly
  a=ice-ufrag:k9kgabpE
  a=candidate:1 1 UDP 2130706431 192.0.2.50 40002 typ host
  a=rtcp-mux
  ```
- Before (`b2b/indialog.go`):
  ```go
  oc := other.caps
  oc.Dir = so.dir
  offer := sdp.NewOffer(oc, 0, 0)
  ```
- After:
  ```go
  oc := other.caps
  oc.Dir = so.dir
  offer := sdp.NewOffer(oc, 0, 0)
  if oc.DTLS != nil {
  	sdp.KeepDTLS(offer, other.neg.Local(), oc.DTLS.Fingerprint) // DTL-016, RFC 8842 §5.5
  }
  ```
  `sdp/dtls.go`:
  ```go
  // KeepDTLS makes a re-offer on a leg negotiated as DTLS-SRTP stay one:
  // same proto, our fingerprint, setup actpass (RFC 8842 §5.5), rtcp-mux,
  // and the a=mid and single-stream BUNDLE group of the earlier description.
  func KeepDTLS(off, prev *Session, fp string) {
  	pm, m := firstLive(prev), firstLive(off)
  	if pm == nil || m == nil || !IsDTLSProto(pm.Proto) {
  		return
  	}
  	m.Proto = pm.Proto
  	m.Attrs = append(m.Attrs,
  		Attr{Name: "fingerprint", Value: fp, HasValue: true},
  		Attr{Name: "setup", Value: "actpass", HasValue: true})
  	if !m.RTCPMux() {
  		m.Attrs = append(m.Attrs, Attr{Name: "rtcp-mux"})
  	}
  	if mid, ok := pm.attr("mid"); ok {
  		m.Attrs = append(m.Attrs, Attr{Name: "mid", Value: mid, HasValue: true})
  		off.Attrs = append(off.Attrs, Attr{Name: "group", Value: "BUNDLE " + mid, HasValue: true})
  	}
  }
  ```
  `DTLSOf`도 함께 고친다. 우리가 `actpass`로 제안한 경우에는 상대 답의 `a=setup`으로 역할을 정한다(상대 `active`이면 우리는 `passive`). 이 수정이 없으면 재제안 뒤 `DTLSOf`가 false를 돌려준다. 더 작은 대안은 지금 역할(`active`/`passive`)을 그대로 제안하는 것이다. RFC 8842 §5.5의 MUST(actpass)와는 어긋나지만, §5.3에 따라 답하는 쪽은 그 값도 받아야 하므로 동작은 한다. 시험: Chrome 제안 호에서 B 보류 → A 재제안이 SAVPF, 같은 지문, mid, BUNDLE을 갖고 `mediasrv` 연관이 유지되는지 확인한다(DTL-016).

### R2 (P1) 핸드셰이크가 끝난 뒤에도 인증되지 않은 epoch 0 경보로 연관이 끊긴다

- 파일: `dtls/handshake.go:40-41` (`record`, `case 0:`), `dtls/handshake.go:64-75` (`alertRecord`)
- RFC: RFC 6347 §4.1(이전 epoch 레코드는 버려도 된다), RFC 6347 §4.1.2.7(무효한 레코드는 조용히 버린다), RFC 5764 §5.1.2
- 내용: epoch 1 키가 생긴 뒤(stDone)에도 epoch 0 평문 레코드를 받아 `alertRecord`로 넘긴다. 평문 `close_notify`나 치명 경보 하나로 `stFailed`가 되고, `media/dtls.go:dtlsEnd`가 SRTP를 끄며 시그널링은 BYE를 보낸다. 피어 주소를 속일 수 있는 경로상 공격자라면 키 없이 통화를 끊을 수 있다. 핸드셰이크가 끝난 뒤 정상 피어는 epoch 0 경보를 보낼 이유가 없다.
- 재현: 임시 시험에서 루프백 핸드셰이크를 끝낸 뒤 `appendPlain(nil, ctAlert, 99, {2,40})`을 클라이언트에 넣자 `err=dtls: peer alert 40`, `done=false`가 나왔다. 서버에 평문 `close_notify`를 넣자 `err=dtls: peer sent close_notify`가 나왔다.
- Before:
  ```go
  switch r.epoch {
  case 0:
  case 1:
  ```
- After:
  ```go
  switch r.epoch {
  case 0:
  	if c.st == stDone {
  		// epoch 1 is in use: a plaintext record now is old or forged (RFC 6347 §4.1)
  		return nil, false
  	}
  case 1:
  ```
  서버가 끝난 뒤 받는 클라이언트 flight 5 재전송은 epoch 1 Finished로 알아보므로(`peerEnd`), 이렇게 바꿔도 마지막 flight 재전송은 그대로 동작한다. 시험: 완료 후 평문 경보와 close_notify는 무시되고, epoch 1 close_notify는 그대로 처리되는지 확인한다.

### R3 (P2) 처음 제안이 `a=setup:active`였던 레그에서 actpass 재제안을 받으면 역할이 바뀐다

- 파일: `sdp/dtls.go:55-66` (`answerSetup`), `sdp/dtls.go:80-85`
- RFC: RFC 8842 §5.3(재제안에 답할 때는 기존 DTLS 역할을 바꾸지 않는 값을 쓴다), §5.5(재제안하는 쪽은 actpass를 쓴다), §3.1(역할이 바뀌면 새 연관)
- 내용: `Answer`는 이전 협상을 모른다. `actpass`에는 항상 `active`로 답한다. 첫 제안이 `active`(우리 `passive`)였고 재제안이 RFC 8842대로 `actpass`이면 우리는 `active`로 답한다. 그러면 역할이 바뀌고 `mediasrv`가 새 핸드셰이크를 시작한다. 상대는 RFC 8842 §5.3에 따라 역할이 그대로라고 보고 클라이언트로 남는다. 양쪽이 모두 클라이언트가 되어 10초 뒤 시간 초과로 끊긴다. 브라우저는 첫 제안에 actpass를 쓰므로 해당하지 않고, `active`를 먼저 제안하는 SBC·게이트웨이에서 생긴다.
- 재현: 코드 경로로 확인했다(`answerSetup("actpass", true)`는 항상 `active`를 돌려준다).
- Before:
  ```go
  v, ok := offer.attrIn(om, "setup")
  setup, good := answerSetup(v, ok)
  ```
- After:
  ```go
  v, ok := offer.attrIn(om, "setup")
  setup, good := answerSetup(v, ok)
  if good && strings.EqualFold(v, "actpass") && c.DTLS.Setup != "" {
  	setup = c.DTLS.Setup // keep the negotiated role on a re-offer (RFC 8842 §5.3)
  }
  ```
  `DTLSCaps`에 `Setup string`(이 레그에서 협상된 우리 역할)을 더하고, 처음 협상한 뒤 `st.capsA.DTLS.Setup`에 채운다.

### R4 (P2) SRT-026 재키 제안의 방향이 상대 관점 그대로 들어간다

- 파일: `b2b/rekey.go:30,38`
- RFC: RFC 3264 §5.1·§8.4(제안의 방향은 제안하는 쪽 관점이다)
- 내용: `cur`는 `legOf(local, remote)`로 만들고, 그 `dir`은 `streamOf(remote)`가 정한 상대 SDP의 방향이다. 상대가 우리를 보류한 상태(상대 `sendonly`, 우리 `recvonly`)에서 재키를 하면 우리 제안이 `sendonly`가 된다. 상대는 `recvonly`로 답하고 보류 방향이 뒤집힌다. 키 수명 90 %에서만 실행되는 경로라 일어날 가능성은 낮다.
- 재현: 코드 경로로 확인했다(`b2b/b2b.go` `streamOf`의 `out.dir = s.Direction(m)`, s는 remote).
- Before:
  ```go
  c.Dir = cur.dir
  ```
- After:
  ```go
  c.Dir = sdp.AnswerDirection(cur.dir, sdp.SendRecv) // our side of what the peer said (RFC 3264 §6.1)
  ```

### R5 (P2) 서버 역할에서 재협상 ClientHello를 치명 경보로 끝낸다

- 파일: `dtls/server.go:114-137` (`serverMessage`의 `return nil, errHandshake`), `dtls/handshake.go:78`(클라이언트만 무시)
- RFC: RFC 5246 §7.4.1.2·§7.2.2(재협상을 원하지 않으면 `no_renegotiation` 경고), RFC 5746 §4.4. DTL-013의 "받지 않는다"(무시)와도 다르다.
- 내용: 완료 뒤 epoch 1로 새 ClientHello를 받으면 `fragment` → `drain` → `serverMessage(stDone)` → `errHandshake`가 되고, `handshake_failure` 치명 경보를 보낸 뒤 레그가 끝난다. 클라이언트 역할은 무시하는데 서버 역할은 그렇지 않다.
- 재현: 임시 시험에서 루프백 완료 뒤 클라이언트 키로 봉인한 ClientHello를 서버에 넣자 `out=1 err=dtls: handshake failure`가 나왔다.
- Before:
  ```go
  if c.st == stDone && r.epoch == 1 && c.cfg.Role == Client {
  	return nil, false
  }
  ```
- After:
  ```go
  if c.st == stDone && r.epoch == 1 {
  	if c.cfg.Role == Server && isNewClientHello(b, c.peerEnd) {
  		return [][]byte{c.alert(alertNoRenegotiation, 1)}, false // warning 100 (RFC 5746 §4.4)
  	}
  	if c.cfg.Role == Client {
  		return nil, false
  	}
  }
  ```
  `isNewClientHello`는 첫 조각이 type 1이고 message_seq가 `peerEnd`보다 큰지 본다. 서버의 Finished 재전송 판정(`peerEnd`)은 그대로 둔다. 이 경고를 쓰려면 경보 상수 `alertNoRenegotiation = 100`을 더한다.

### R6 (P2) ServerHello가 클라이언트가 요청하지 않은 확장을 넣는다

- 파일: `dtls/messages.go:299-301` (`marshalServerHello`)
- RFC: RFC 5246 §7.4.1.4("ClientHello에 없던 확장 종류는 ServerHello에 넣지 않는다"), RFC 5746 §3.6(RI 확장이나 SCSV가 있으면 빈 RI를 넣는다), RFC 8422 §5.2
- 내용: `renegotiation_info`와 `ec_point_formats`를 항상 넣는다. 클라이언트가 RI 확장도 SCSV(0x00FF)도 보내지 않았다면 RI를 넣으면 안 되고, 엄격한 클라이언트는 `unsupported_extension`으로 끊는다. `parseClientHello`는 SCSV를 기록하지 않는다. 브라우저와 OpenSSL은 둘 다 보내므로 지금 영향은 작다.
- 재현: `parseServerHello(marshalServerHello(..., ems=false))`의 결과가 `reneg=true points=true`였다(요청과 상관없이).
- Before:
  ```go
  b = appendExt(b, extRenegotiationInfo, func(b []byte) []byte { return append(b, 0) })
  b = appendExt(b, extPointFormats, func(b []byte) []byte { return append(b, 1, 0) })
  ```
- After:
  ```go
  if m.ext.reneg || has16(m.suites, scsvRenegotiation) {
  	b = appendExt(b, extRenegotiationInfo, func(b []byte) []byte { return append(b, 0) })
  }
  if m.ext.hasPoints {
  	b = appendExt(b, extPointFormats, func(b []byte) []byte { return append(b, 1, 0) })
  }
  ```
  `marshalServerHello`가 ClientHello 정보를 받도록 인자를 바꾼다.

### R7 (P2) 조각난 ClientHello를 받지 못한다

- 파일: `dtls/handshake.go:96` (`off == 0 && n == total`일 때만 `clientHello`)
- RFC: RFC 6347 §4.2.3(모든 핸드셰이크 메시지는 조각날 수 있다)
- 내용: ClientHello가 여러 조각으로 오면 `fragment`로 재조립된 뒤 `serverMessage(sWaitHello, ClientHello)`에 닿고, 그곳에서 `errHandshake`로 실패한다. 지금 브라우저의 ClientHello는 300바이트 안팎이라 MTU 1200에서는 생기지 않는다. 작은 MTU 경로나 확장이 큰 클라이언트에서 생긴다. 쿠키 교환 전 조각은 상태를 만들지 않는다는 원칙(DTL-014)과 함께 설계해야 한다(쿠키 교환 전 조각은 버리고, 쿠키가 맞는 두 번째 ClientHello만 재조립하는 식).
- 재현: 임시 시험에서 클라이언트 MTU를 120으로 두자 `server st=stFailed, errS=dtls: handshake failure`가 나왔다.
- Before:
  ```go
  dup, err := c.fragment(typ, total, seq, off, frag, r.epoch)
  ```
- After:
  ```go
  if c.st == sWaitHello && typ == hsClientHello { // a fragmented hello: whole ones only before the cookie
  	if out, ok := c.helloFragment(r, seq, total, off, frag, from, now); ok {
  		return out, again
  	}
  	continue
  }
  dup, err := c.fragment(typ, total, seq, off, frag, r.epoch)
  ```
  `helloFragment`는 상한이 작은(예: 2 KB, 1개) 별도 버퍼에 모아 완성되면 `clientHello`로 넘긴다.

### R8 (P2) 지문 검증이 가장 강한 해시를 고르지 않는다

- 파일: `dtls/crypto.go:151-163` (`Match`)
- RFC: RFC 8122 §5("가장 선호하는 해시 함수의 지문 집합을 골라 그 가운데 하나와 맞는지 확인한다")
- 내용: 알려진 해시의 지문 중 어느 하나만 맞아도 통과한다. 상대가 sha-256과 sha-512를 함께 주면, RFC는 sha-512로 확인하라고 하지만 우리는 sha-256 일치만으로 통과한다. 해시 강도를 낮추는 방향이지만 sha-256도 충분히 강하다.
- Before:
  ```go
  for _, f := range fps {
  	h := hashOf(f.Hash)
  ```
- After:
  ```go
  best := strongest(fps) // sha-512 > sha-384 > sha-256 among the ones given
  for _, f := range fps {
  	if f.Hash != best {
  		continue
  	}
  	h := hashOf(f.Hash)
  ```

### R9 (P2) 305와 380도 Contact를 새 Request-URI로 따라간다

- 파일: `ua/uac_response.go:109`, `ua/redirect.go:21`
- RFC: RFC 3261 §21.3.5(305: Contact는 거쳐야 할 프록시이며 Request-URI가 아니다), §21.3.6(380: 대안 서비스는 본문에 있고 재시도 대상이 아니다)
- 내용: 3xx를 모두 같은 방식으로 처리한다. 305의 Contact를 목적지로 삼으면 원래 Request-URI가 없어지고, 380에서 Contact를 따라가는 것도 의도와 다르다. 실제로 쓰이는 일은 드물다.
- Before:
  ```go
  if retryable && code >= 300 && code < 400 && u.redirect(c, resp) { // UAC-018
  ```
- After:
  ```go
  if retryable && code >= 300 && code < 400 && code != 305 && code != 380 && u.redirect(c, resp) { // UAC-018
  ```

## 준수 확인 목록

**DTLS (`dtls/`)**
- 레코드 헤더 13바이트, epoch·48비트 sequence, 한 데이터그램의 여러 레코드, 깨진 꼬리만 버림 (RFC 6347 §4.1, §4.1.1)
- AES-128-GCM: 4바이트 salt + 8바이트 explicit nonce(epoch‖seq), AAD = seq_num‖type‖version‖평문 길이, 태그 16 (RFC 5288 §3, RFC 5246 §6.2.3.3, RFC 6347 §4.1.2.1)
- 재생 창 64, 인증된 레코드만 표시, 위조 레코드는 상태를 바꾸지 않고 버림 (RFC 6347 §4.1.2.6, §4.1.2.7)
- PRF(SHA-256), master secret, key expansion 40바이트 분할(키 16×2, IV 4×2) (RFC 5246 §5, §6.3, §8.1)
- EMS: session_hash가 ClientKeyExchange까지 포함, "extended master secret" 라벨, 상대가 없으면 일반 master secret (RFC 7627 §3, §4, D-57 ③)
- Finished: 12바이트 verify_data, 자기 Finished 전까지의 전사, 상대 Finished는 epoch 1에서만, `hmac.Equal` (RFC 5246 §7.4.9)
- CertificateVerify: ClientKeyExchange까지의 전사에 서명, ecdsa_secp256r1_sha256만 허용 (RFC 5246 §7.4.8)
- ServerKeyExchange 서명 범위 client_random‖server_random‖params, named_curve, X25519·P-256 (RFC 8422 §5.4)
- HelloVerifyRequest: 쿠키는 출발지 주소와 random의 HMAC으로 상태 없음, 레코드 sequence는 ClientHello에서 복사, 첫 ClientHello·HVR은 전사에서 뺌, 두 번째 ClientHello와 ServerHello의 message_seq는 1 (RFC 6347 §4.2.1, §4.2.2). 참고로 HVR의 server_version은 fefd다. RFC는 feff를 SHOULD로 권하지만 DTLS 1.2 클라이언트는 둘 다 받아야 하므로 지적하지 않았다.
- 재전송: 비행 단위, 재전송마다 새 레코드 sequence, 1초에서 두 배씩 최대 60초, 상대 비행의 마지막 메시지가 반복되면 다시 보냄, 서버의 마지막 비행은 보관했다가 재전송 (RFC 6347 §4.2.4, §4.2.4.1)
- 조각·재조립: offset·length 경계 검사, 메시지 16 KB·버퍼 64 KB·앞선 메시지 8개 상한 (RFC 6347 §4.2.3, DTL-021)
- 확장: 중복 확장은 decode_error, 모르는 확장은 무시, 클라이언트의 빈 RI·SCSV, 상대 RI가 비어 있지 않으면 실패 (RFC 5246 §7.4.1.4, RFC 5746 §3.4·§3.6)
- use_srtp: 서버 선호 순서로 하나만 선택, 클라이언트는 자기가 제시한 프로파일인지와 응답이 하나인지 확인, 빈 MKI (RFC 5764 §4.1.1~§4.1.3)
- exporter: "EXTRACTOR-dtls_srtp", 문맥 없음, 60바이트를 client key‖server key‖client salt‖server salt로 분할, 역할별 송수신 배치 (RFC 5764 §4.2, RFC 5705)
- 버전: DTLS 1.2만, ClientHello의 더 새로운 버전 허용, 1.0은 protocol_version (RFC 6347 §4.2.1)
- 다중화: 0~3 STUN, 20~63 DTLS, 128~191 RTP/RTCP, 나머지 버림 (RFC 7983 §7)
- 지문: 미디어 단위가 세션 단위보다 우선, 해시 이름은 대소문자 무시, 모르는 해시는 건너뜀 (RFC 8122 §5. R8은 별도)
- 종료: close_notify를 epoch 1로 보냄, close_notify·치명 경보를 받으면 SRTP를 멈추고 시그널링에 알림 (RFC 5246 §7.2.1, DTL-015. 완료 뒤 epoch 0 처리는 R2)
- 핸드셰이크 경로 고정(ICE 지명 경로, 다른 주소의 DTLS 무시), 완료 전 RTP 버림 (RFC 5764 §5.1.2, DTL-012)

**SDP**
- 답의 proto는 제안과 같음, `a=fingerprint` 없음·`a=rtcp-mux` 없음은 488, `-dtls off`면 488 (RFC 5764 §8, RFC 8842 §5, D-57 ②)
- `a=setup`: actpass·passive에는 active, active에는 passive, 없으면 passive(제안 쪽 기본값 active), holdconn은 거절 (RFC 4145 §4, RFC 5763 §5. 재제안은 R3)
- 단일 m= BUNDLE: 같은 mid로 답하고, 그룹은 받아들인 mid만 포함 (RFC 8843 §7.3)
- rtcp-mux 답 (RFC 5761 §5.1.1), SAVPF 답에 rtcp-fb를 넣지 않음 (RFC 4585 §4.2 허용), extmap·ssrc·msid를 되돌려 보내지 않음
- 실제 Chrome 제안(`sdp/testdata/chrome-offer.sdp`)으로 PCMU/PCMA/G722를 고르고 opus는 고르지 않음
- ICE 재시작(ufrag 변경)만으로는 DTLS 연관을 유지 (RFC 8842 §6), 지문이나 역할이 바뀌면 새 연관 (RFC 8842 §3.1). `tls-id`는 받지도 내지도 않음(§5.3: 제안에 없으면 답에 넣지 않음)

**SRT-026 재키**
- DTLS 레그는 재키하지 않고 SDES 레그만 재키 (`cur.srtp == nil`이면 건너뜀)
- 새 키로 새 문맥(ROC 0)을 만들고, 키가 같은 방향은 문맥을 유지 (`media/srtp.go` SetSRTP; RFC 4568 §7.1.4, RFC 3711 §9.2)
- 실패하거나 거절되면 Rollback하고 기존 키를 계속 사용 (RFC 4568 §7.1.4 "rejected ⇒ old parameters remain"), o= 버전은 Negotiator가 증가 (RFC 3264 §8). 방향은 R4 참고

**S3 항목**
- 3xx: Call-ID, From 태그, 처음 To 유지, CSeq 증가, 새 트랜잭션, q 높은 순, 시도한 URI와 sips→sip 건너뜀, 최대 3회 (RFC 3261 §8.1.3.4, §26.4; 305/380은 R9)
- Reason: `Q.850;cause=` 대소문자 무시, 따옴표 안의 쉼표·세미콜론 처리, 1~127 범위 (RFC 3326 §2)
- Diversion은 마지막 항목(가장 오래된 전환), History-Info는 첫 항목의 URI와 둘째 항목의 `cause` (RFC 5806 §4, RFC 7044 §6.3, RFC 4458)
- multipart/mixed: boundary 필수·70자 이하, 닫는 구분자 필수, 첫 application/sdp 부분 사용, Content-Type 없는 부분은 text/plain, 없으면 415 + `Accept: application/sdp`, INFO의 415는 `application/dtmf-relay` (RFC 2046 §5.1, RFC 5621 §3, RFC 3261 §21.4.13)
- G.722: PT 9, `G722/8000`, 20 ms마다 타임스탬프 160 (RFC 3551 §4.5.2, Table 4)
- REG-018: 백오프 값과 Retry-After 중 큰 값을 쓰고, `120 (comment);duration=` 형식을 파싱하며, 하루를 넘으면 하루로 자름 (RFC 5626 §4.5, RFC 3261 §20.33)
