# M6 기능 검수 (F)

검수일: 2026-12-11. 대상 `git diff ea0b582 aeea641`, 기준 `docs/requirements/m6.md` 13.1~13.11. 원본 코드는 바꾸지 않았다. 재현 시험은 검수 복사본에만 두었고 끝난 뒤 지웠다.

## 1. 판정

**조건부 승인**. P0 0, P1 2, P2 2.

DTLS-SRTP 레그 혼자 쓰는 경우(봇 호, echobot)는 처음부터 끝까지 동작한다. 그러나 DTLS 레그를 상담사 쪽 SIP 레그와 브리지한 뒤 re-INVITE가 오가면 브라우저 레그가 깨진다(F1, F2). 브라우저 호를 상담사로 넘기는 경로는 S4 범위(DTL-018)에 들어 있으므로 릴리스 전에 고쳐야 한다.

## 2. 확인 범위

- `go vet ./...`, `go test -race -count=1 ./...` 전체 통과(종료 0).
- `go run ./test/reqcheck -strict`(CI 접두어·`-skip` 목록 그대로): 902건 가운데 883건 연결, 열린 19건은 `-skip`과 같다.
- 네 실행 파일 `-version`: 한 줄 형식 `<이름> devel+<커밋> commit <커밋> built <시각> go<버전>`, 종료 0.
- `test/smoke/examples.py`: 여섯 묶음 모두 PASS(bot 묶음은 RTP 호 포함).
- 빠른 시작 1·3장 명령을 로컬에서 실행: 두 프로세스의 `/readyz`가 `ready`, `/metrics`에 `sipstack_build_info`·`vbgw_calls`·SOK-009 런타임 지표가 있다.
- systemd 단위: `TimeoutStopSec`(vbgw 6분 > `-drain-agent` 5분, vbgw-media 7분 > `-drain` 6분, sipproxy 60초 > `-drain` 32초), `After=` 순서, 보안 옵션.
- DTLS: `go test -cpu 2 -run TestConcurrentHandshakes`가 3회 모두 약 0.02초(기준 1초). 핸드셰이크 한 번은 0.44 ms/op, 585 allocs.
- 코드 읽기: `b2b/{events,rekey,indialog,inbound,diversion}.go`, `media/{dtls,codec,resample,relay,session,srtp}.go`, `mediasrv/server.go`, `sdp/{dtls,oan}.go`, `ua/{redirect,multipart,oan}.go`, `syntax/reason.go`, `cmd/echobot/main.go`.
- 재현 시험 셋(b2b 리그, 지운 뒤 기록): 브리지 안의 브라우저 hold, 상담사가 브라우저를 hold, hold 중 재키, tel URI와 따옴표가 든 Diversion·History-Info(문제 없음).

## 3. 지적

| ID | 심각도 | 요구사항 | 파일:줄 | 내용 |
| --- | --- | --- | --- | --- |
| F1 | P1 | DTL-016, DTL-018, ICE-014 | `b2b/indialog.go:186-191` | 브리지된 브라우저 레그가 re-INVITE(hold 등)를 보내면 그 레그의 mctl `update`에서 DTLS와 ICE가 빠진다. 미디어 프로세스는 `SetDTLS(nil)`, ICE 끔, SRTP 없음으로 바뀌어 브라우저에 평문 RTP를 보낸다. 브라우저는 평문을 버리므로 소리가 끊긴다 |
| F2 | P1 | DTL-001, DTL-018 | `b2b/indialog.go:124-126` (`passReinvite`) | 상담사 쪽이 re-INVITE(hold, 세션 갱신)를 보내면 브라우저 쪽으로 가는 offer가 `RTP/AVP`다. DTLS 레그에 다른 proto를 제안하는 셈이라 브라우저가 거절하고(488), 상담사의 hold도 실패한다 |
| F3 | P2 | SRT-026 | `b2b/rekey.go:37` | 재키 offer의 방향으로 `cur.dir`(상대가 보낸 방향)을 그대로 쓴다. 상대가 hold(sendonly) 중일 때 재키하면 우리 offer도 `sendonly`가 되어 hold 방향이 뒤집힌다 |
| F4 | P2 | SRT-026, SRT-008 | `b2b/rekey.go:40-41, 62-66`, `srtp/srtp.go:293-294` | 재키가 491(glare)이나 다른 오류로 실패하면 다시 하지 않는다. `srtp_key_warn`은 문맥마다 한 번만 오르는데(`c.warned`), 주석은 "다음 경고가 다시 시도한다"고 적고 있다. 실패 한 번이면 키가 상한까지 가서 그 방향 미디어가 멈춘다 |

### F1 재현

시험(b2b 리그, `fakeMedia.Update`가 `p.DTLS`·`p.ICE`를 기록하게 하고): Chrome offer로 호를 시작하고 → 상담사 200 → ACK → 브라우저가 `a=sendonly` re-INVITE를 보낸다. 브라우저가 받은 200에는 `UDP/TLS/RTP/SAVPF`, 지문, `a=setup:active`가 있어 SDP는 맞다. 그러나 `update c-5-1`의 인자가 `DTLS=nil ICE=nil`이었다:

```
zz_review_test.go:44: A leg update lost DTLS (<nil>) or ICE (<nil>)
```

원인: `so := streamOf(off)`는 offer 하나만 보고 만든 stream이라 `dtls`·`ice`가 비어 있다. `reinviteDone`은 `srtp`만 옮긴다. `mediasrv.apply`는 `a.DTLS == nil`이면 `SetDTLS(nil)`을 부르고, `applyICE(nil)`은 ICE와 rtcp-mux를 끈다.

Before (`b2b/indialog.go`):
```go
if err := r.AcceptSDP(mine.neg, mine.caps); err == nil {
    if s, ok := legOf(mine.neg.Local(), mine.neg.Remote()); ok {
        so.srtp = s.srtp // the keys of the offer just answered (SRT-016)
    }
    b.cfg.Media.Update(mine.mid, so.params(), holding(so.dir))
}
```
After:
```go
if err := r.AcceptSDP(mine.neg, mine.caps); err == nil {
    if s, ok := legOf(mine.neg.Local(), mine.neg.Remote()); ok {
        so.srtp, so.dtls, so.ice = s.srtp, s.dtls, s.ice // keys, DTLS role and fingerprints, ICE (SRT-016, DTL-016)
    }
    b.cfg.Media.Update(mine.mid, so.params(), holding(so.dir))
}
```
회귀 시험: 위 시나리오에서 `update`의 DTLS가 `Setup "active"`, ICE가 nil이 아님을 확인한다. `fakeMedia.Update`도 `dtls`·`ice`를 기록해야 한다(지금은 `srtp`만 기록해서 이 결함이 드러나지 않았다).

### F2 재현

같은 리그에서 상담사가 대화 안 INVITE(`a=sendonly`)를 보냈다. 브라우저 쪽으로 간 re-INVITE:

```
m=audio 40002 RTP/AVP 0 8 101
a=sendonly
a=ice-ufrag:...   (지문, a=setup 없음)
```

원인: `passReinvite`는 `sdp.NewOffer(oc, ...)`로 offer를 만드는데, D-57 ①("우리는 DTLS를 제안하지 않는다")에 따라 `NewOffer`는 DTLS를 넣지 않는다. 그러나 이미 DTLS로 협상된 레그에 대한 re-offer는 새 제안이 아니다. RFC 8842 §5.5에 따라 같은 proto, 지문, `a=setup`(이전 역할 그대로), mid로 다시 제안해야 한다.

Before (`b2b/indialog.go`):
```go
oc := other.caps
oc.Dir = so.dir
offer := sdp.NewOffer(oc, 0, 0)
```
After (sdp에 re-offer 도우미를 두는 안):
```go
oc := other.caps
oc.Dir = so.dir
offer := sdp.NewOffer(oc, 0, 0)
if cur, ok := sdp.DTLSOf(other.neg.Local(), other.neg.Remote()); ok && oc.DTLS != nil {
    // an established DTLS-SRTP leg is re-offered as it is: same proto,
    // fingerprint, our role, mid/BUNDLE (RFC 8842 §5.5, DTL-016)
    sdp.KeepDTLS(offer, other.neg.Local(), cur.Setup, oc.DTLS.Fingerprint)
}
```
`KeepDTLS`는 offer의 오디오 m= 줄에 지난 local의 proto를 쓰고, `a=fingerprint`, `a=setup:<cur.Setup>`, `a=rtcp-mux`, `a=mid`, `a=group:BUNDLE`을 넣는다. 같은 방법을 rekey가 아닌 모든 우리 쪽 re-offer(세션 갱신 `ua/oan.go`의 `NewOffer` 경로)에 쓴다. 회귀 시험: 위 시나리오에서 브라우저 쪽 re-INVITE에 `UDP/TLS/RTP/SAVPF`, 같은 지문, `a=setup:active`가 있는지 확인한다.

### F3 재현

SRTP required 브리지, 발신자가 hold(`sendonly`) → 우리 답 `recvonly` → `srtp_key_warn` c-5-1. 발신자에게 간 재키 re-INVITE가 `a=sendonly`였다(기대 `recvonly`).

Before (`b2b/rekey.go`):
```go
c.Dir = cur.dir
```
After:
```go
c.Dir = sdp.AnswerDirection(cur.dir, sd.caps.Dir) // our side of what the peer last said (hold stays hold)
```
(`AnswerDirection`이 sendonly→recvonly, recvonly→sendonly로 뒤집는지 확인하고 쓴다. 아니면 `sd.neg.Local()`의 방향을 그대로 쓴다.)

### F4 재현

코드 추적으로 확인했다. `srtp.(*ctx).count`는 `!c.warned`일 때 한 번만 `OnWarn`을 부르고 `warned = true`로 둔다. `rekeyDone`이 `code` 491을 받으면 `Rollback`하고 `RekeyFailed`만 센다. 이 문맥에서는 다음 경고가 오지 않는다.

Before (`b2b/rekey.go`):
```go
if code < 200 || code >= 300 {
    sd.neg.Rollback()
    b.Stats.RekeyFailed.Add(1) // the old keys go on to their limit (SRT-008)
    return
}
```
After:
```go
if code < 200 || code >= 300 {
    sd.neg.Rollback()
    b.Stats.RekeyFailed.Add(1)
    if code == 491 && st.rekeyTries < 3 { // glare: try again after RFC 3261 §14.1's wait
        st.rekeyTries++
        b.after(st, glareWait(dlg), func() { b.rekey(st, sd.mid) })
    }
    return
}
```
`rekey`의 `SendOffer` 실패(다른 offer가 나가 있음)도 같은 방법으로 미뤄서 다시 한다. 회귀 시험: 재키 re-INVITE에 491을 주면 잠시 뒤 두 번째 재키 INVITE가 나간다.

## 4. 태그는 있지만 합격 기준을 다 증명하지 못하는 시험

| 요구사항 | 시험 | 빠진 것 |
| --- | --- | --- |
| DTL-016 | `mediasrv/dtls_test.go:49` | "유지"만 시험한다. 지문이나 역할이 바뀌었을 때의 새 핸드셰이크와 "전환 중 끊김 없음"(이전 키로 계속)을 보는 시험이 없다. 시그널링 쪽 re-INVITE 시험도 없어서 F1, F2가 드러나지 않았다 |
| DTL-018 | `media/dtls_test.go:77`, `mediasrv/dtls_test.go:49` | 미디어 계층의 DTLS↔SDES·평문 브리지만 본다. b2b에서 DTLS A 레그와 SIP B 레그를 브리지한 뒤의 re-INVITE는 시험이 없다(F1, F2) |
| DTL-001 | `b2b/dtls_test.go` | "트렁크 B 레그에 DTLS 없음"을 단언하지 않는다. 재현 시험에서 B 레그 INVITE에 DTLS가 없음은 확인했다(충족). 단언을 더해 두는 것이 좋다 |
| SRT-026 | `b2b/srtp_test.go:89` | A 레그 재키, 두 번째 경고 무시, B 레그 키 유지만 본다. B 레그 재키, 491, 재키 중 통화 종료, hold 중 재키(F3)는 시험이 없다 |
| RSN-001 | `syntax/reason_test.go` | 파서 표는 충분하다. 다만 CANCEL의 Reason은 어디서도 읽지 않는다(`ua/server.go` `OnCancel`). 요구사항 문구("BYE, CANCEL, 최종 응답")와 달라서 CDR·봇 `q850`에 CANCEL 원인이 남지 않는다. 파서 기준으로는 통과지만 문구와 맞추려면 `OnCancel`에서 `syntax.Q850Cause(creq)`를 `st.q850`에 넣어야 한다 |
| DTL-022 | `dtls/dtls_test.go:470` | 시험은 in-process 쌍 100개다(UDP, 미디어 세션 없음). 합격 기준의 "2코어"는 시험에서 `-cpu`로 고정하지 않는다. `go test -cpu 2`로 0.02초를 따로 확인했다 |

## 5. 충족 확인

- **F0 이월**: ICE-018, ADM-011, ADM-012, REG-021, REG-022, SBC-029, SBC-030, CDR-014, CDR-015, OPS-014. 태그 시험이 합격 기준을 직접 본다.
- **SOK-009, PRF-001, PRF-003**: 실행 중 `/metrics`에 `go_goroutines`, `go_heap_live_bytes`, `process_open_fds`, `go_gc_cycles_total`이 있다.
- **CMP-009**: `freeswitch` 프로파일 값(100rel, rfc4733, pai, 1800/90 uac, PCMU·PCMA·G722). G.722는 트렁크 `codecs`에 있을 때만 쓴다(D-54 임시 적용과 일치).
- **UAC-018, UAC-019**: q 순서, 같은 Call-ID·From 태그·To, CSeq +1, 시도 3번, 루프, sips→sip 건너뛰기, `NoRedirect`.
- **RSN-002, RSN-003, VBG-028**: CDR `q850`, 봇 `end.q850`, `diverted_from`/`diversion_reason`. tel URI, 따옴표 안 쉼표, URI 헤더가 든 History-Info도 맞게 꺼낸다(재현 시험).
- **SDP-020, SDP-021**: multipart에서 SDP를 꺼내 호가 성립한다. SDP 없음, 닫히지 않은 경계, 경계 없음은 415와 `Accept: application/sdp`, re-INVITE 415에도 붙는다.
- **COD-007, COD-009, COD-010, COD-011, VBG-029, VBG-030**: G.722 160바이트/320샘플, PT 9 `G722/8000`, 2:1 변환, 브리지 변환과 같은 코덱 그대로 전달, `-bot-rate 16000`이면 640바이트 프레임. 16 kHz일 때 안내음·톤도 `atRate`로 맞춘다.
- **DTLS 단독 경로**: SAVPF offer → 답(지문, `setup:active`, rtcp-mux, mid·BUNDLE, opus·rtcp-fb 없음) → mctl `start`에 역할과 지문, SDES 키 없음 → 미디어 핸드셰이크 → SRTP. 실패하면 BYE `Reason: SIP;cause=488;text="dtls <원인>"`, CDR `media_lost`(DTL-009). `-dtls off`나 인증서 없는 미디어 프로세스는 488. DTL-002~008, 011~015, 017, 019~021, 023도 태그 시험으로 확인했다. DTL-010은 증빙으로 닫혀 있다.
- **PKG-001, PKG-002**: 네 실행 파일 `-version`, `sipstack_build_info`, 시작 로그 첫 줄에 버전. **PKG-005**: 시작·종료 순서와 `TimeoutStopSec`이 드레인 시간보다 길다. **PKG-007**: 예시 묶음 스모크 PASS. **PKG-010**: 시험 있음.
- **DOC-004**: `test/flagdoc`가 `-h`와 `docs/flags.md`를 대조하고 통과한다. **DOC-001 빠른 시작**: 명령, 포트, `/readyz` 응답, 지표 이름, `-tone` 기본 50, `go 1.24`가 실제와 맞다.
