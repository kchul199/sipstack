# M1~M3 에이전트 검수 결과

검수일: 2026-11-19. 5개 관점(RFC 준수, 설계, 기능, 보안, 서비스 운영)을 독립 에이전트가 코드와 문서를 읽고 판정했다.
요구사항 448/448 추적, `go test ./... -race`, vet, gofmt 통과 상태에서 진행했다.

## 1. 판정

| 관점 | 판정 | 핵심 |
|---|---|---|
| RFC 준수 | 반려 | UAS가 Record-Route를 응답에 복사하지 않음, Session Timer 협상이 실제 동작과 불일치, re-INVITE delayed offer 처리 |
| 보안 | 반려 | 인증 잠금 우회·남용, 미디어 수신 무방비, maddr 응답 경로, 반사 증폭 |
| 설계 | 조건부 승인 | 계층·의존 규칙은 지켜짐. 상태 플래그 정리 누락, 문서와 코드 불일치 |
| 기능 | 조건부 | 일부 약한 테스트, 명세와 코드 불일치 |
| 서비스 | 조건부 | echobot 운영 옵션, 수신 무음 감지 없음 |

## 2. 이번에 고친 것 (회귀 테스트 포함)

| ID | 내용 | 테스트 |
|---|---|---|
| S1 | 응답 경로가 `maddr`를 따라가던 것 → 무시 (D-9) | `transport/tcp_test.go`, `TestTCPStack_MaddrIsNotFollowed` (되돌리면 실패 확인) |
| S9, S10 | 미디어: 상대 주소가 없으면 모든 패킷 폐기, LatchFollow는 처음 한 번만, 협상된 PT(0/8)만 수신 | `TestReceiveDropsWithoutRemote`, `TestLatchFollowOnce`, `TestReceiveAcceptsAnsweredCodecs` |
| S2 | 미디어 주소 검사(멀티캐스트·브로드캐스트·링크로컬·1024 미만 포트) 후 488. echobot은 ACK 전까지 송신 보류 | `TestCheckRemote` |
| S3 | 잠금 키를 (사용자, 클라이언트 IP)로, 위조 nonce 실패는 세지 않음 → 타인이 계정을 잠글 수 없음 | `TestLockoutIsPerUserAndClient` |
| S4 | 실패 표 가득 차면 조용한 항목 정리, 키 길이 제한 | `TestFailureTableSweeps` |
| S8 | `qop=auth` 필수 (qop 없는 응답 거부) | `TestServerRequiresQop` |
| S13 | nonce 비밀키 16바이트 미만이면 500으로 닫힘 | `TestServerShortSecretFailsClosed` |
| S5 | TCP 본문을 도착하는 만큼만 할당. 소스별 연결 상한 기본 100 (음수=끔) | 기존 TCP 테스트 통과 (메모리 고정 효과는 실측 필요) |
| F1 | UAS가 1xx(100 제외)·2xx에 Record-Route를 요청 순서대로 복사 (RFC 3261 §12.1.1) | `TestUASCopiesRecordRoute` |
| F4 | Supported에 `100rel`, Session 사용 시 `timer` 자동 포함 | `TestOptionsAndRequire` 갱신 |
| F5 | `Require: 100rel` 호에서 `Ringing()`은 신뢰성 있는 180으로 전송 | `TestRingingIsReliableWhenRequired` |
| F6, V2 | 상대가 UPDATE를 허용하지 않으면 refresher를 uac로 지정, 상대가 timer도 모르면 타이머 없음. 이전에는 UAS refresher로 협상하고도 갱신하지 못해 만료 시 BYE | `TestSessionNoUpdateFromPeer`, `TestSessionNoUpdateNoRefresh` |
| (부수) | UAC INVITE에 Allow 추가 (UPDATE 포함). 없으면 상대가 갱신 수단을 알 수 없음 | e2e 테스트 |
| F10 | DTMF 볼륨 63 초과 시 감김 방지, SDP fmtp를 0-15로 | 기존 테스트 통과 |

## 3. 보류했다가 2차로 처리한 것 (2026-11-19)

| ID | 처리 | 테스트 |
|---|---|---|
| R12, inUp/inReOpen | UPDATE·re-INVITE 슬롯은 트랜잭션이 끝나거나 다이얼로그가 끝나면 비운다. 앱이 답하지 않으면 다음 요청이 영원히 500이던 문제 | `TestUpdateSlotFreedWhenTxEnds` |
| R1 | 다이얼로그가 끝난 뒤 UPDATE/re-INVITE Accept는 `ErrDialogEnded` | `TestUpdateAcceptAfterBye` |
| R2 | 벨 타임아웃(기본 180초, 후 CANCEL)과 CANCEL 타임아웃(32초, 후 408로 실패 보고). `UACConfig.RingTimeout`, `CancelTimeout` | `TestUACRingAndCancelTimeout`, `TestUACAnswerStopsRingTimer` |
| R3 | 앱에 대한 `OnTerminated`는 다이얼로그당 한 번 | 기존 BYE/타이머 시험 |
| R4 | UPDATE 완료·중단 때 `upds` 항목 삭제 | 기존 UPDATE 시험 |
| R8 | 끝낸 다이얼로그에 같은 2xx가 다시 오면 ACK만 하고 되살리지 않는다. Contact 없는 2xx는 INVITE의 Request-URI로 대체 | `TestUACRepeated2xxAfterEndStaysTerminated` |
| R9, R10 | 세션 타이머 BYE 실패에도 다이얼로그를 끝낸다. 끝난 다이얼로그에 `Hangup`은 BYE를 또 보내지 않는다 | 기존 시험 |
| R6 | 미디어 콜백 안에서 `Close`를 불러도 교착하지 않는다 | `TestCloseInsideCallback` |
| R11 | echobot은 SIGTERM의 우아한 종료 뒤 남은 호에 BYE를 보낸다 | `test/smoke/echobot_term.py` |
| V6, V7 | echobot `-advertise`(Via/Contact 주소, 와일드카드 listen 대응), RTP 포트 범위 검증, 파일 수 한도 경고 | 스모크 |
| S8 잔여 | Digest `uri`가 Request-URI와 같아야 한다 (`CheckURI`) | `TestServerCheckURI` |
| F2 | 응답한 re-INVITE의 ACK를 앱에 전달(`ServerConfig.OnReinviteACK`). SDP 없는 re-INVITE의 answer가 ACK에 온다 | `TestReinviteACKReachesApp` |
| F3 | UAS가 보내는 갱신에도 우리 Min-SE | `TestUASRefreshCarriesMinSE` |
| 약한 테스트 | PRACK 재전송 시각 6곳(변이 확인), CSeq 경계, 501 Allow, 재시도 기본값, 지터 기본값과 Jump 경계 | 위 항목마다 |
| 문서 | PRK-006 주석(504는 PRK-003), UAS-002 문구, uas-core.md, sizing.md 한계 | |

## 3-2. 그래도 하지 않은 것

| ID | 이유 |
|---|---|
| S6 무상태 챌린지 | INVITE 서버 트랜잭션은 재전송 흡수에 RFC가 요구한다. 트랜잭션 없이 401을 보내려면 상태 없는 계층을 새로 만들어야 한다. 완화책은 소스별 속도 제한(`SourceLimit`)과 `TrustedPeers`. 실제 공격 규모를 본 뒤 M4에서 판단 |
| S7 in-dialog 예약 검증 | `InDialogReserve`가 상한 도달 시에도 BYE를 통과시키는 방식은 있다. 다이얼로그 존재 여부를 먼저 확인한 뒤 통과시키는 검증은 트랜잭션 계층이 UA 상태를 알아야 해서 계층 규칙과 맞지 않는다. M4에서 설계 |
| R5 UDP 전용 | M4 TCP 요청 경로(RSV)와 함께 |
| 요청 경로 resolver | M4 (D-15의 한계) |

## 4. 약한 테스트

3장 표에서 보강했다. PRACK 재전송 시각은 변이(간격 2배→3배)를 넣어 실패하는 것을 확인했다. 나머지는 경계값을 직접 단언한다.

## 5. 문서와 코드 불일치

- UAS-002, PRK-006, uas-core.md, sizing.md는 2차 처리에서 맞췄다.
- D-1, D-4는 m1-gate.md 표에만 있어서 decisions.md에 같은 내용으로 옮겼다.

## 6. 검수 이후 상태

`go vet`, gofmt, `go test ./... -race`, reqcheck(448/448) 통과. 인증 타이밍 테스트(AUT-019)는 부하에서 가끔 흔들리며 실측 전까지 열린 조건이다.

## 7. 결정과 반영 (2026-11-19)

1. REG/NAT: IP 트렁크 먼저, 계정 등록은 확장 가능하게 (D-13). `TrustedPeers` 접근 목록 추가, 등록을 붙일 지점을 문서화.
2. 수신 무음 30초 후 BYE (D-14). 미디어 `RxTimeout`, 봇 옵션, echobot `-rx-timeout`, 실제 BYE 송신을 `test/smoke/echobot_silent.py`로 확인.
3. 대화 중 요청 목적지는 RFC 기준 (D-15). `Dialog.NextHop()`, F7을 닫음.

위 3건으로 3장의 V1, F7이 해결되었다.
