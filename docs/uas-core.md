# UAS 코어: 2xx 재전송과 ACK 매칭 (설계서 7장 보완)

상태: 구현·검증 완료(패키지 `ua`). 요구사항: DLG-003/004/006/007/008/010/011/012/013/014/015, UAS-003/004/016.

## 1. 왜 트랜잭션이 아니라 UAS 코어인가

RFC 3261 §13.3.1.4: INVITE에 대한 2xx는 서버 트랜잭션이 재전송하지 않는다(RFC 6026의 Accepted 상태는 Timer L = 64×T1 동안 트랜잭션 매칭만 유지한다). 2xx 재전송은 UAS 코어의 일이다. 2xx에 대한 ACK는 **새 branch**를 가진 별도 요청이라 IST와 매칭되지 않고, 스택에서는 `OnStray`로 올라온다(결정 D-3). 따라서 UAS 코어는 다이얼로그 키(Call-ID, From 태그, To 태그)와 CSeq로 ACK를 직접 맞춘다.

**사용자 실수 방지.** TU가 `ServerTx.Respond`로 2xx를 직접 보내면 한 번만 나가고 재전송도 ACK 처리도 없다. 이를 막기 위해 (1) `ServerTx.Respond` 문서에 INVITE 2xx 경고를 붙이고 `ua.UAS.Accept`를 안내했으며, (2) `Accept`가 재전송, ACK 매칭, 포기 후 BYE, 상한을 한 번에 맡는 헬퍼다. 앱 코드는 INVITE의 2xx에 `Accept`만 쓴다.

## 2. 구성

| 요소 | 내용 |
|---|---|
| 위치 | `ua` 패키지. 의존: syntax, transport, transaction, internal/shard, obs (depcheck 표에 등록) |
| 소유 | shard마다 UAS 1개. 해당 shard 고루틴에서만 접근하므로 락이 없다 |
| 주입 | `StackConfig.NewTU(shardID, sched)`: shard의 타이머 휠을 TU에 넘긴다. 기존 `tuFor` 인자는 NewTU가 없을 때만 쓴다 |
| 하위 계층 | `Sender`(transport.Send), `Requester`(`*Stack`의 `Send`, BYE용) |
| 피어 주소 | `transaction.base.Peer()`. `Accept`는 서버 트랜잭션에서 이를 얻는다 |

## 3. 동작

1. `Accept(tx, resp)`: 2xx와 Contact 확인, To 태그 보강, 트랜잭션으로 1회 전송, 다이얼로그 저장(`Accepted`), 재전송 타이머와 포기 타이머(64×T1) 시작.
2. 재전송: T1에서 시작해 2배씩, T2 상한. 기본값에서 0.5, 1, 2, 4, 4 … 초 간격(전송 시각 0.5, 1.5, 3.5, 7.5, 11.5 …).
3. `HandleACK(msg)`: `OnStray`와 `OnRequest`(IST Accepted 상태에서 올라온 ACK) 양쪽에서 호출한다. (Call-ID, From 태그, To 태그)로 다이얼로그를 찾고 CSeq가 INVITE의 CSeq와 같아야 한다. 일치하면 타이머를 모두 멈추고 `Confirmed`. 이미 Confirmed면 중복 ACK로 흡수한다.
4. 64×T1(32초) 안에 ACK가 없으면 `OnAckTimeout` 훅, BYE 1건 전송, 다이얼로그 삭제.
5. `End(d)`: BYE 수신/송신, 거부 등으로 종료. 타이머를 멈추고 저장소에서 지운다(DLG-013).
6. BYE 등 in-dialog 요청 생성: `Dialog.NewRequest(method)`. route set은 INVITE의 Record-Route를 같은 순서로 저장하고(DLG-006), 첫 Route에 lr가 있으면 Request-URI는 remote target, 없으면 strict routing 규칙(DLG-010/011/012). 로컬 CSeq는 요청마다 1 증가(DLG-008).

## 4. 경계와 자원

- 상태 상한: `MaxDialogs`(기본 50000/shard). 초과 시 `Accept`가 `ErrTooMany`를 돌려주고 호출자가 503을 보낸다. 지표 `Refused`.
- 타이머는 다이얼로그당 최대 2개. ACK 또는 종료 시 모두 해제된다(테스트에서 휠의 활성 타이머 0 확인).
- 재전송 중인 2xx 메시지는 ACK 즉시 해제한다.
- 재전송 송신 실패는 Warn 로그만 남기고 다음 주기에 다시 시도한다.
- 로그에는 call_id만 쓰고 메시지 내용은 넣지 않는다.

## 5. 지표

`sip_uas_2xx_retransmits_total`, `sip_uas_ack_matched_total`, `sip_uas_ack_timeouts_total`, `sip_uas_ack_unmatched_total`, `sip_uas_dialogs` (모두 `shard` 레이블).

## 6. 검증 결과

- 단위(`ua/uas_test.go`, -race): Accept의 태그와 Contact, 재전송 간격, ACK 즉시 중단과 BYE 없음, 중복 ACK, CSeq/태그 불일치, 64×T1 BYE 1건, route set 3종, End 후 저장소 복귀, 상한, 잘못된 입력.
- 통합(echouas + sipsim, loopback, 200 CPS × 10초, 4 shard): 호 1999건 모두 ACK 매칭(`ack_matched` 1999, `ack_unmatched` 0), 종료 후 다이얼로그 0, panics 0. `strays` 1999는 설계대로 2xx ACK이며 UAS 코어가 처리한 값이다.
- 통합(ACK 미전송 UDP 클라이언트): 200이 0.0, 0.5, 1.5, 3.5, 7.5, 11.5 … 31.5초에 도착, BYE가 32.0초에 1건 도착, 이후 다이얼로그 0.

## 7. 요청 처리 `ua.Server` (UAS-001~012, 015, DLG-009)

`Server`는 shard마다 하나이고 `transaction.TU`와 `CancelHandler`를 모두 구현한다. 앱은 `ua.Handler`(OnInvite, OnCancelled, OnTerminated)만 구현한다. INVITE마다 `*Call`이 앱에 전달되고 앱은 `Ringing()`, `Accept(contentType, body)`, `Reject(code)` 중에서 답한다.

| 요청 | 처리 |
|---|---|
| INVITE | Require에 지원하지 않는 태그가 있으면 420과 Unsupported(UAS-011). 같은 Call-ID, From 태그, CSeq이고 branch가 다른 INVITE가 진행 중이면 482(UAS-015). To 태그가 있는데 다이얼로그가 없으면 481, 낮은 CSeq면 500, 그 외 re-INVITE는 우리 re-INVITE가 진행 중이면 491(UAS-014), 앱이 `ReinviteHandler`를 구현했으면 앱에 전달(UAS-018), 아니면 501. 나머지는 앱에 전달 |
| CANCEL | 대상이 없으면 481. 있으면 CANCEL에 200. INVITE가 아직 최종 응답 전이면 487을 보내고 앱에 OnCancelled(UAS-006). 이미 최종 응답이 나갔으면 200만 보낸다(UAS-007) |
| BYE | 다이얼로그가 없으면 481(UAS-009). 원격 CSeq가 저장값보다 낮으면 500(DLG-009). 그 외 200, 다이얼로그 삭제, 앱에 OnTerminated("bye")(UAS-008) |
| ACK | re-INVITE의 2xx를 기다리는 다이얼로그면 그것을 먼저 확인(UAS-019), 아니면 `UAS.HandleACK`(UAS-004, UAS-016) |
| OPTIONS | 200과 Allow. 지원 옵션 태그를 설정했으면 Supported도 넣는다(UAS-010) |
| 그 외 | To 태그가 있는데 다이얼로그가 없으면 481. `Known`에 있는 메서드는 405와 Allow, 나머지는 501과 Allow(UAS-012) |

ACK 미수신 시 UAS가 BYE를 보내고 앱에는 OnTerminated("ack timeout")가 간다. 우리 쪽에서 끊을 때는 `Hangup(d)`가 BYE를 보내고 다이얼로그를 지운다. `Server`는 진행 중인 INVITE만 `calls`와 `seen`에 두고 그 트랜잭션이 끝나면 지우므로 상태가 트랜잭션 한도 안에 머문다.

**UAS-012 결정(제안값, 번복 가능).** RFC 3261 §8.2.1은 "이해하지 못하는 메서드는 501"이고 §21.5.2는 "이해하지만 이 자원에 허용하지 않으면 405와 Allow"다. 이에 따라 알 수 없는 메서드는 501, 알지만 처리하지 않는 메서드(`Known`, 예: REGISTER, SUBSCRIBE)는 405로 한다. 두 경우 모두 Allow를 붙인다.

**UAS-013(416).** Request-URI의 알 수 없는 스킴은 파서가 오류로 올려 transport 계층이 이미 416으로 거절하므로 Server에는 따로 두지 않았다. 실제 UDP 경로로 416 응답, To 태그, 핸들러 미전달, `sips:`는 통과를 확인하는 시험(transport `TestUDP_UnknownSchemeAnswers416`)이 있다.

**상대 re-INVITE(UAS-018, UAS-019).** 앱이 `ReinviteHandler`를 구현하면 `OnReinvite(r)`가 불리고 `r.Accept(contentType, body)` 또는 `r.Reject(code)`로 답한다(바로 또는 나중에, shard 고루틴에서). Accept는 2xx를 재전송하고 ACK(re-INVITE의 CSeq)가 오면 멈추며, 64*T1 안에 오지 않으면 BYE를 보내고 앱에 OnTerminated("ack timeout")가 간다. SDP 협상 자체(미디어)는 앱의 몫이다. 구현하지 않은 앱은 예전처럼 501을 받는다. 우리 re-INVITE가 진행 중이면 491(UAS-014)이 먼저다.

**Early 다이얼로그.** UAS-002의 "Early 다이얼로그"는 `Call`이 To 태그를 들고 있는 것으로 대신한다. 별도 Early 저장은 100rel/PRACK(M3)에서 `Server.early`(Call-ID, From 태그, 우리 태그 키)로 들어갔고, 신뢰성 있는 임시 응답을 보낸 호에만 쓴다.

## 8. 전송 `Mux` (OPS-013)

`transport.Mux`는 여러 전송을 하나의 `Transport`로 보이게 한다. `Send`는 목적지의 프로토콜로 전송을 고르고, 프로토콜이 없으면 `ErrNoTransport`를 돌려준다. `Start`가 하나라도 실패하면 이미 시작한 전송을 멈춘다. `Transport.Send`의 비차단 계약(UDP는 즉시 쓰기, 스트림은 연결별 쓰기 큐에 넣고 가득 차면 오류)을 코드 주석에 명시했다. 스택 위쪽은 전송이 늘어도 바뀌지 않는다.

## 9. UAC 코어와 `Stack.Cancel` (UAC-001~008, 012, DLG-001/002/004/005/016/017)

**스택 쪽 추가**

| API | 역할 |
|---|---|
| `Stack.SendRef(req, dst, tu)` | `Send`와 같되 `Ref{Branch, Shard}`를 돌려준다. 트랜잭션이 만들어지기 전에도 유효하다 |
| `Stack.Cancel(ref, tu, errFn)` | 그 INVITE의 CANCEL을 보낸다. 1xx 전이면 첫 1xx까지 기다리고(UAC-005), 최종 응답 뒤면 `ErrTooLate`(errFn으로 알림). CANCEL은 INVITE와 같은 top Via(branch 포함)와 CSeq 번호로 만든다(UAC-006, `syntax.NewCANCEL`) |
| `Stack.SendACK(req, dst)` | 2xx에 대한 ACK. 트랜잭션 밖에서 새 branch의 Via를 붙여 곧바로 전송한다(§13.2.2.4) |
| `Stack.Post(callID, fn)` | 그 Call-ID를 맡은 shard 고루틴에서 fn을 실행한다 |

**`ua.UAC` (shard마다 하나)**

- `Dialer.Invite(opts, handler)`가 Call-ID를 만들고(무작위@Contact 호스트) 그 shard로 넘긴다. 이후 모든 상태는 그 shard 고루틴에서만 만진다. 이벤트는 `CallHandler`(OnRinging, OnAnswered, OnFailed, OnEnded)로 같은 고루틴에서 나온다.
- INVITE는 Max-Forwards 70, 태그가 있는 From, To, Call-ID, `CSeq 1 INVITE`, Contact를 갖는다(UAC-001).
- 1xx에 To 태그와 Contact가 있으면 Early 다이얼로그를 만든다(DLG-001). 180/183은 OnRinging(UAC-002).
- 2xx: Early가 Confirmed로 바뀌고(DLG-002), route set은 2xx의 Record-Route를 역순으로 다시 정한다(DLG-005), remote target은 2xx의 Contact(DLG-007). ACK는 INVITE와 같은 CSeq 번호로 보낸다(UAC-003). OnAnswered.
- 같은 2xx가 다시 오면(트랜잭션 Accepted 상태의 `OnResponse`든, 트랜잭션이 끝난 뒤 `OnStray`든) 그때마다 ACK를 다시 보낸다(DLG-016). stray 응답은 `Server.OnStray`가 UAC로 넘긴다.
- 분기: 첫 2xx로 확정하고, 다른 To 태그의 2xx에는 ACK 뒤 BYE를 보낸다(DLG-004, DLG-017). `KeepForks`로 바꿀 수 있다.
- CANCEL과 2xx의 경주: CANCEL을 요청한 뒤 2xx가 먼저 오면 ACK 뒤 BYE로 정리하고 OnFailed(487)로 알린다(UAC-007).
- 3xx~6xx는 OnFailed(코드)로 올리고 Early 다이얼로그를 지운다(UAC-004, DLG-013). INVITE 타임아웃과 전송 오류는 OnFailed(0, 사유)(UAC-012).
- `Hangup()`은 응답 전이면 CANCEL, 응답 뒤면 BYE(UAC-008). BYE에 최종 응답이 오면 OnEnded. 상대의 BYE는 `Server`가 두 저장소를 모두 찾아 200을 보내고 UAC에는 OnEnded("remote bye")로 알린다.
- 경계: `MaxCalls`(기본 shard당 50000, 진행 중 호와 다이얼로그의 합). 넘으면 OnFailed로 즉시 실패한다. 3xx~6xx나 타임아웃 뒤에는 호를 곧바로 지우고, 2xx 뒤에는 분기 2xx를 받기 위해 INVITE 트랜잭션이 끝날 때까지(Timer M) 둔다.
- 지표: `sip_uac_invites_total`, `_answered_total`, `_failed_total`, `_reack_total`, `_fork_bye_total`, `_late_2xx_total`, `sip_uac_live`.

**제한(알려 둠).** 호 안의 모든 요청(INVITE, ACK, BYE)은 `NextHop` 한 곳으로 보낸다. Route/Record-Route의 주소 해석(resolver, M2 후반)은 아직 없다. 인증 재시도와 re-INVITE는 §10.

**검증.** 단위 테스트(가짜 스택)와, 실제 UDP loopback 두 스택으로 호 설정과 BYE(양쪽 상태 0), 응답 전 CANCEL(상대 앱 OnCancelled, 487, 상태 0), 486 거절, 연결 불가 타임아웃을 확인했다(`ua/e2e_test.go`). 트랜잭션 쪽은 CANCEL 대기, 필드 일치, 너무 늦음, 알 수 없는 branch를 `transaction/cancel_test.go`에서 확인했다.

## 10. 인증 재시도와 re-INVITE (UAC-009~011, UAS-014, AUT-001~009)

**`auth` 패키지** (다른 패키지에 의존하지 않는다)

- `ParseChallenge`가 realm, nonce, opaque, algorithm, qop, stale, domain을 읽는다(AUT-001). 인용 문자열의 `\"` 이스케이프를 처리하고, 같은 이름이 두 번 나오거나 따옴표가 닫히지 않으면 거부한다.
- `Response`가 MD5, SHA-256, SHA-512-256(와 `-sess`)으로 응답 값을 만든다(AUT-002~004). MD5와 SHA-256은 RFC 7616 예제값과 일치한다. **SHA-512-256은 RFC 8760 예제값을 아직 못 넣었다**(현재 시험은 같은 공식을 따로 계산해 비교한다). 예제 값을 받으면 `TestResponseSHA512_256`에 넣는다.
- `Session`이 nc(8자리 16진수)와 cnonce를 관리한다. nonce가 바뀌면 nc가 1부터 다시 시작한다(AUT-005). `Authorization`이 username, realm, nonce, uri, response, algorithm, qop, nc, cnonce, opaque를 채운다(AUT-006). qop는 `auth`만 지원하고 `auth-int`만 오면 `ErrNoQOP`.
- `CredentialProvider.Lookup(realm, user)`로 비밀을 받는다(AUT-008). `auth.Static`은 사용자 하나짜리 구현.

**UAC의 재시도 (UAC-009, UAC-017)**

- 401은 `WWW-Authenticate`를 `Authorization`으로, 407은 `Proxy-Authenticate`를 `Proxy-Authorization`으로 답한다. 같은 Call-ID와 From 태그, CSeq +1, 새 branch로 INVITE를 다시 보낸다. 프록시(407)와 등록 서버(401)가 차례로 요구하면 두 헤더를 함께 붙인다.
- 한 응답에 Digest 챌린지가 여럿이면 지원하는 것 중 가장 강한 알고리즘을 고른다(SHA-512-256 > SHA-256 > MD5).
- **다시 보내는 조건.** 그 realm의 첫 챌린지이거나 `stale=true`일 때만 보낸다(AUT-007). 자격 증명을 보낸 뒤 같은 realm에서 stale이 아닌 챌린지가 또 오면 거부된 것으로 보고 재전송 없이 실패한다. `Credentials`가 없거나 `Lookup`이 실패해도 재전송 없이 `OnFailed(401/407, 사유)`로 끝낸다(AUT-008). 사용자 이름은 `InviteOpts.AuthUser`, 없으면 From의 user.
- **최대 재시도.** `UACConfig.AuthMaxRetries`(기본 2)를 넘으면 재전송 없이 실패한다(AUT-009). 이 값은 요구사항 문서 8장 5번(미정)에 대한 제안이다.
- 지표: `sip_uac_auth_retry_total`, `sip_uac_auth_failed_total`.

**re-INVITE (UAC-010, UAC-011, UAS-014)**

- `OutCall.Reinvite(opts, fn)`이 확정된 다이얼로그에서 re-INVITE를 보낸다(다음 CSeq, 다이얼로그의 route set과 remote target, Contact, 본문). 한 번에 하나만 보낼 수 있고, 응답 전이거나 이미 진행 중이면 `fn(0, nil)`로 즉시 알린다. 결과는 shard 고루틴에서 `fn(코드, 응답)`으로 온다(타임아웃과 전송 오류는 0).
- 2xx에는 re-INVITE의 CSeq 번호로 ACK를 보낸다. 반복된 2xx에도 그때마다 보낸다. 2xx의 Contact로 remote target을 갱신한 뒤 ACK를 만든다. (이때 `UAC.ack`가 응답의 CSeq 번호를 쓰도록 바꿨고, stray로 온 처음 INVITE의 2xx도 올바른 CSeq로 ACK한다.)
- **491 (glare).** `GlareDelay`: Call-ID를 만든 쪽은 2.1~4초, 아닌 쪽은 0~2초 뒤에 같은 내용으로 다시 보낸다(CSeq는 또 +1). 재시도는 `ReinviteMaxRetries`(기본 3)까지이고, 넘으면 `fn(491, resp)`. 지연은 shard 시계로 센다(시험에서는 가상 시계). 기다리는 동안 BYE가 오거나 다이얼로그가 끝나면 타이머를 끄고 `fn(0, nil)`.
- **UAC-017.** 확정된 호의 re-INVITE와 BYE는 INVITE에서 쓴 자격 증명을 처음부터 함께 보낸다(nonce 재사용, nc 증가). 401/407이 오면 `refreshAuth`가 세션을 갱신하고 CSeq를 올려 다시 보낸다(요청당 최대 `AuthMaxRetries`회). 같은 nonce를 non-stale로 거절하면(INVITE의 판정과 달리, 자격 증명을 미리 보냈으므로 새 nonce는 정상 갱신으로 본다) 재전송 없이 401/407이 결과이고, BYE는 호를 끝낸다. 상대가 만든 호의 다이얼로그에는 자격 증명이 없어 해당 없다.
- **UAS-014.** 우리 re-INVITE가 진행 중일 때 상대의 re-INVITE가 오면 `Server`가 491로 거부한다. 491을 받고 재전송 타이머를 기다리는 동안은 "진행 중"이 아니므로 거부하지 않는다(상대의 재시도가 먼저 통과할 수 있게). 상대 re-INVITE의 전달과 2xx 재전송은 UAS-018, UAS-019(7장)이고, SDP 협상 자체는 앱의 몫이다.
- 지표: `sip_uac_reinvite_total`, `sip_uac_reinvite_glare_total`.

**`Call.RejectWith(code, headers...)`**: 401의 WWW-Authenticate, 3xx의 Contact, 503의 Retry-After처럼 헤더가 필요한 거절용.

**제한(알려 둠)**

- re-INVITE에 401/407이 오면 재시도하지 않고 그 코드를 `fn`에 넘긴다. BYE에 대한 챌린지도 같다. 인증된 INVITE 뒤의 요청에 미리 Authorization을 붙이는 일은 아직 없다.
- 서버 쪽 Digest(AUT-010~020, 챌린지 발급과 검증)는 아직 없다. 시험용 서버는 `ua/e2e_test.go`의 `digestApp`.
- UAS 쪽에서 re-INVITE를 *보내는* API는 아직 없다. 로직(`GlareDelay`의 비소유자 경로, `Dialog.reinv`)은 Call-ID를 만든 쪽이 아닌 다이얼로그에도 동작하도록 해 두었고, 단위 시험이 그 경로를 확인한다.

**검증.** 단위 시험 20여 건(`ua/uac_auth_test.go`, `auth/digest_test.go`)과 실제 UDP loopback 시험(`TestE2EDigestRetry`): 챌린지 → 재전송(CSeq 2, SHA-256, 서버가 응답 값을 직접 검증) → 연결, 그리고 비밀번호가 틀린 경우 INVITE 2건 뒤 실패하고 세 번째가 가지 않는 것을 확인했다.

## 11. 아직 남은 것

- 상대 re-INVITE와 UPDATE의 처리(SDP 협상)는 미디어 협상(M3)과 함께. Route 주소 해석(resolver)도 그때.
- 서버 쪽 Digest(AUT-010~020).
- 재전송 중인 2xx의 byte 기반 메모리 예산은 바이트 예산 작업에 포함.
