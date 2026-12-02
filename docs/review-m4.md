# M4 에이전트 검수 결과 (G-01)

검수일: 2026-12-02. 기준은 `m4-sprints.md` 7장 G-01이다. 다섯 관점(RFC 준수, 보안, 설계, 기능, 서비스 운영)을 독립 에이전트가 맡았다. 각 에이전트는 원본을 바꾸지 않고, 자기 복사본에서 코드를 읽고 재현 시험을 돌려 판정했다.

검수 시작 상태는 다음과 같다.
- 요구사항: 633/633 추적
- 정적 검사: `go vet`, gofmt 통과
- 시험: `go test -race ./...`는 시험 하나가 간헐적으로 실패했다(아래 2.4). 그 밖에는 모두 통과했다.

각 관점의 원래 보고서는 [review-m4/](review-m4/)에 그대로 둔다. 보고서에 나오는 `/tmp/...` 경로는 검수용 복사본이며 남기지 않았다.

## 1. 판정

| 관점 | 판정 | P0 | P1 | P2 | 핵심 |
|---|---|---|---|---|---|
| RFC 준수 | 조건부 승인 | 0 | 6 | 7 | proxy §16·RFC 3263(Timer C, 3xx 상한, 다음 서버), REFER 앞 NOTIFY, proxy PAI, B의 401/407/503 전달 |
| 보안 | 조건부 승인 | 0 | 5 | 7 | proxy 열린 릴레이와 PAI, 봇 전환 대상 무제한, 접근 목록 없는 vbgw, DNS TTL 상한, proxy 컨텍스트 누수 |
| 설계 | 조건부 승인 | 0 | 3 | 9 | vbgw-media 수신 무음 타이머 미동작, 전환 실패 뒤 레그 상태 불일치, mctl 쓰기가 샤드를 막음 |
| 기능 | 조건부 승인 | 0 | 6 | 7 | 미디어 풀의 늦은 alloc·alloc 중 해제, 드레인 중 생긴 상담사 호, 봇 엔진 유실 정책, Replaces 뒤 nil 역참조 |
| 서비스 운영 | 조건부 승인 | 0 | 8 | 6 | 두 프로세스 동시 종료, `-media-ip`·DNS 설정 검증, `/readyz`가 미디어 용량을 모름, 로그 식별자, 녹취 실패, 장애 격리 설정 미연결 |

다섯 관점 모두 **P0 없이 조건부 승인**이다. 관점끼리 겹치는 지적(R5·S1·F5, S3·V8)을 하나로 합치면 P1은 25건이고, **25건 모두 이번에 고쳤다**(2장). P2 가운데 CI를 흔드는 두 건(F7, F8)과 고치는 김에 같이 닫힌 몇 건도 고쳤다. 나머지 P2는 3장에 남긴다.

## 2. 이번에 고친 것 (회귀 시험 포함)

시험 이름 옆의 "변이 확인"은 수정을 되돌렸을 때 그 시험이 실패하는 것을 직접 확인했다는 뜻이다.

### 2.1 호를 끊거나 자원을 잡는 결함

| ID | 내용 | 시험 |
|---|---|---|
| D1 | vbgw-media가 세션을 만들 때 수신 무음 시간을 넘기지 않아 `rx_silence`가 오지 않았다. 그래서 BYE 없이 사라진 상대의 호가 회수되지 않았다. `media.Session.SetRxTimeout`을 추가했고, `start`의 `rx_timeout_s`를 적용한다 | `mediasrv.TestRxSilenceEvent` (변이 확인) |
| D2 | 주의 깊은 전환이 실패하거나 봇 브리지가 실패하면 상담 레그를 버리는데, 레그 표에서는 B가 계속 살아 있었다. 그래서 다음 전환이 항상 503이었다. 버릴 때 `Pair.B`를 Ended로 둔다 | `b2b.TestBotAttendedTransferRetryAfterFailure` (변이 확인) |
| D3 | `mctl.DoAsync`가 샤드 고루틴에서 직접 소켓에 썼다. 미디어 프로세스가 읽기를 멈추면 SIP 처리가 최대 6초 멈췄다. 이제 전용 쓰기 고루틴과 큐(4096)를 쓴다. 큐가 가득 차거나 쓰기가 실패하면 연결을 닫고, 연결을 잃었을 때와 같은 절차로 호를 정리한다(`ErrBusy`) | `mctl.TestDoAsyncDoesNotBlockOnStalledPeer` |
| F1 | 첫 미디어 프로세스의 alloc이 시간을 넘겨 두 번째로 넘어간 뒤, 첫 프로세스가 늦게 만든 레그의 이벤트가 그대로 호에 전달됐다. 임대가 끝나면 `released`가 와서 정상 호가 32초 뒤 끊겼다. 이제 다른 프로세스에 있는 레그의 이벤트는 버리고, 늦게 생긴 레그는 해제한다 | `b2b.TestPoolLateAllocOnOtherProcess` |
| F2 | alloc 응답이 오기 전에 호가 끝나면 레그가 풀에 영구히 남아 부하 수가 틀어졌다. 이제 응답이 오면 바로 해제한다 | `b2b.TestPoolReleaseDuringAlloc` |
| F3 | 드레인 중에 봇이 상담사로 브리지한 호를 넘기지 않아, 5분 상한에서 고객과 상담사의 통화가 끊겼다. 이제 드레인 중에 생긴 상담사 호도 REFER+Replaces로 넘긴다(D-36) | `b2b.TestDrainBotBridgeIsHandedOff` |
| F6 | Replaces로 A 레그가 다른 샤드로 옮긴 봇 호에서 번호로 전환을 요청하면 nil 역참조로 패닉이 났다(샤드가 복구함). 이제 "URI로 달라"는 결과를 돌려준다 | 코드 경로 수정(nil 검사) |
| R1 | Timer C가 만료됐을 때 그 가지가 `100 Trying`만 받았으면 CANCEL 없이 408을 만들었다. 그래서 클라이언트 트랜잭션이 Proceeding에 남아 컨텍스트가 샜다. 이제 100도 임시 응답으로 보고 CANCEL한다. 응답이 하나도 없던 가지도 CANCEL을 걸어 둔다(§16.8) | `proxy.TestTimerC` 보강 |
| R2 | 3xx 재귀가 가지 상한에 닿으면 최종 응답을 보내지 않았다. 이제 408로 답한다(§16.7 6) | `proxy.TestRecurseAtCapStillAnswers` |
| S5 | 리졸버 응답을 샤드에 넘기는 `Post`가 실패하면(큐 가득 참) 응답을 버려 컨텍스트가 5분 남았다. 이제 50 ms마다 최대 32초 다시 넣는다 | `proxy.TestLocatedRetriedWhenShardFull` |
| V1 | vbgw-media의 `-drain` 기본값이 120초라, 노드를 통째로 내리면 상담사 호가 5분 상한 전에, 그것도 안내 없이 끊겼다. 기본값을 6분으로 바꾸고(상담사 상한 5분 + 안내 + 여유) 종료 순서를 운영 문서에 적었다 | 스모크 `vbgw_drain.py` |

### 2.2 규격 위반 (RFC, 자체 요구사항)

| ID | 내용 | 시험 |
|---|---|---|
| R3, D9 | stateful proxy가 DNS 결과의 첫 주소만 썼다. 이제 응답 전에 503, 전송 오류, 시간 초과가 나면 새 branch로 다음 주소에 보낸다. 실패한 주소는 `MarkFailed`로 뒤로 미룬다(RFC 3263 §4.3, RSV-010) | `proxy.TestNextServer` |
| R4 | REFER의 202보다 먼저 온 NOTIFY에 481로 답해서 성공한 전환이 결과 없음으로 끝났다. 이제 그 NOTIFY를 구독으로 받는다(RFC 6665 §4.1.2.4) | `ua.TestReferNotifyBefore202` |
| R5, S1, F5 | proxy에 신뢰 경계를 넣었다. `TrustedPeers`(`sipproxy -trusted-peers`) 밖에서 온 요청은 PAI를 지운다. 밖으로 나가는 다음 홉에는 PAI를 보내지 않는다(PAI-006). 신뢰하지 않는 출처가 다른 도메인으로 보내는 새 요청은 403으로 거절해 열린 릴레이를 막는다. 랩에서 쓰려면 `-relay`를 켠다 | `proxy.TestTrustBoundary` |
| R6 | B 레그의 401/407(A에게 줄 챌린지 헤더가 없음)과 503(앞단이 우리 노드를 장애로 봄)을 A에 그대로 넘겼다. 이제 A에는 403과 500으로 준다. 봇 전환 결과에는 원래 코드를 그대로 준다 | `b2b.TestAgentStatusMapping` |
| F4 | VBG-010의 "봇 엔진이 끊기면 설정에 따라 전환"이 없었다. `vbgw -bot-lost <URI>`를 주면 그 대상으로 브리지하고, 그것도 실패하면 BYE로 끝낸다. VBG-007(봇이 끊을 때 동작 설정)은 3장 | `b2b.TestBotLostPolicy` |

### 2.3 신뢰 경계와 운영

| ID | 내용 | 시험 |
|---|---|---|
| S2 | 봇의 전환 대상에 제한이 없어, 봇 링크로 아무 번호나 걸 수 있었다. 이제 고객 쪽 호스트, `-agent` 호스트, `-bot-lost` 호스트, `-transfer-to`에 적은 호스트만 허용한다. URI 헤더(`?…`)가 붙은 대상은 거절한다. 거절하면 결과 403과 `TransfersRefused` 카운터가 남는다 | `b2b.TestBotTransferTargetPolicy` |
| S3, V8 | vbgw는 `-trusted-peers`가 비어 있으면 누구의 INVITE든 받았다. 이제 loopback이 아닌 주소에서 듣는데 목록이 비어 있으면 시작하지 않는다. 랩에서는 `-open`으로 연다 | `cmd/vbgw.TestCheckPeers` |
| S4 | DNS 캐시 TTL에 상한이 없었다. 이제 최대 1일(`MaxTTL`)이고, 최상위 비트가 선 TTL은 0으로 본다(RFC 2181 §8) | `resolve.TestCacheTTLCapped` |
| S6 | mctl 호 ID에 `..`를 넣으면 녹취 파일이 `RecordDir` 밖에 쓰였다. 이제 호 ID는 `c-<숫자>-<숫자>`만 받는다 | `mediasrv.TestCallIDShape` |
| V2 | `-media-ip`가 `0.0.0.0`, 멀티캐스트, 이 호스트에 없는 주소여도 시작했다. 이제 시작할 때 거절한다 | `cmd/vbgw-media.TestCheckMediaIP` |
| V3 | `/readyz`가 미디어 프로세스의 용량과 드레인 상태를 몰랐다. 이제 stats 폴링에 `max_calls`와 `draining`을 싣고, 받을 수 있는 미디어가 0이면 `media full or draining`으로 답한다 | `b2b.TestPoolAccepting` |
| V4 | `-agent` 호스트가 이름인데 `-dns`가 비어 있어도 시작했다. 이제 시작할 때 거절한다 | 시작 검증 |
| V5, D8 | B2BUA 로그 줄의 `call_id`와 `module`이 `-`였다. 이제 A 레그의 Call-ID, 모듈, 샤드, 미디어 호 ID(`mid`)가 모든 줄에 붙는다 | 코드 경로 수정 |
| V6 | 녹취가 실패해도 아무 데도 드러나지 않았다. vbgw-media에 `RecordFailed` 카운터를 추가해 `-stats`의 `record_failed`로 보이게 했다(시작 실패, 파일 마감 실패). 디스크 여유 감시는 3장 | 코드 경로 수정 |
| V7 | vbgw와 sipproxy에 장애 격리(`Fault`)와 출처별 속도 제한(`SourceLimit`)이 연결되지 않아 `/healthz`가 503이 될 수 없었다. 이제 1분에 panic `-fatal-panics`(기본 20)회면 `/healthz` 503, vbgw는 드레인한 뒤 종료 코드 3으로 끝난다. `-max-tx`, `-src-rate`, `-src-burst`, `-src-exempt` 플래그도 추가했다 | 코드 경로 수정 |

### 2.4 시험 안정성

| ID | 내용 |
|---|---|
| (G-01 전) | `TestUDP_UnknownSchemeAnswers416`: 서버는 416을 보낸 뒤에 카운터를 올린다. 클라이언트가 응답을 먼저 읽으면 카운터가 아직 0이라 가끔 실패했다. 이제 카운터가 올라갈 때까지 기다린다(20회 반복 통과) |
| F7 | farewell 재생 위치를 `release`와 tick 고루틴이 동시에 읽고 써서 race 검사에 걸렸다. `atomic.Int64`로 바꿨다 |
| F8 | `e.Sessions()[0]`를 길이 확인 없이 읽던 시험 네 곳에 길이 확인을 넣었다 |

## 3. P2 처리 결과 (D-38, 2026-12-02)

처음에는 P2 36건을 다음 단계로 남겼다. D-38에 따라 M5 전에 모두 처리했다. 커밋은 `m4-p2` 브랜치의 세 개다(프로토콜·보안, 기능·운영, 구조 정리).

| ID | 내용 | 처리 |
|---|---|---|
| R7 | 4xx 중에서 응답을 고를 때 401/407/415/420/484를 우선하지 않는다(§16.7 6 SHOULD) | 고침. `preferred4xx` |
| R8 | Max-Breadth가 병렬 그룹보다 작으면 남는 대상을 조용히 버린다(RFC 5393 §5.3.3) | 고침. 넘친 대상은 뒤의 직렬 그룹으로 간다 |
| R9 | 중계할 때 출력 seq가 도착 순서 카운터라, 원본의 순서 바뀜과 중복이 가려진다 | 고침. 원본 seq에 고정 오프셋(`relaySeqOff`) |
| R10, R11 | WebSocket: 첫 조각이 빈 payload이면 1002로 끊는다. close 직후 TCP를 바로 닫는다 | 고침. 빈 첫 조각 허용. 우리 close 뒤 상대 close를 1초 기다린다 |
| R12 | B2BUA가 B 레그 Max-Forwards를 70으로 새로 쓴다 | 고침. A의 값에서 1을 빼고, 1이면 483(RFC 7332 §3) |
| R13 | 이중 Record-Route가 인터페이스를 프로토콜로만 고른다(다중 홈) | 고침. 받은 소켓과 목적지 인터페이스로 고른다(stateless 포함) |
| S7 | WebSocket 핸드셰이크 응답 헤더 크기에 상한이 없다 | 고침. 16 KB |
| S8 | Replaces를 받을 때 출발지가 원래 대화 상대인지 보지 않는다(RFC 3891 §7) | 고침. 바꿀 대화의 상대 주소에서 온 것만 받는다(`ReplacesRefused`) |
| S9 | 숫자 URI는 loopback, 0.0.0.0, 멀티캐스트를 거르지 않는다 | 고침. 0.0.0.0, ::, 멀티캐스트는 대상 없음. proxy는 와일드카드 수신 주소의 자기 주소를 self로 본다 |
| S10 | 녹취에 보존 기간, 용량 상한, 디스크 여유 감시가 없다 | 고침(D-38 범위). `-record-min-free`(기본 1 GiB) 아래면 새 녹취를 하지 않고 `record_no_space`를 센다. 디렉터리가 다른 사용자에게 열려 있으면 경고. 보존 기간 삭제는 운영 몫 |
| S11, V10 | mctl 토큰을 명령줄로만 받아 `ps`에 보인다 | 고침. `VBGW_MEDIA_TOKEN` 환경 변수 |
| S12 | `Resolver.sips` 맵에 상한이 없다 | 고침. 24시간 만료와 크기 상한 |
| D4 | mediasrv가 호를 다 만들기 전에 등록해, 동시 `release`가 포트를 놓칠 수 있다 | 고침. `released` 표시로 alloc·봇 연결이 끝난 뒤 스스로 닫는다 |
| D5 | b2b.go 크기(1100행)와 상태 플래그 | 고침. 관심사별 파일 8개로 나눔. 다이얼로그별 협상기 찾기는 `sideOf` 하나. 전환 플래그 둘은 `xferKind` 하나 |
| D6 | mctl 명령의 타입 없는 인자 | 고침. `mctl/ops.go`에 명령·이벤트 이름과 인자 타입. mediasrv는 표로 분기 |
| D7 | `TestProcessSplit`의 금지 목록이 좁다 | 고침. vbgw-media가 링크해도 되는 패키지 허용 목록 |
| D10 | 가짜 Call-ID로 샤드 작업을 보낸다 | 고침. `Stack.PostShard` |
| D11 | `MediaPool.forget`이 전역 잠금 안에서 모든 레그를 훑는다 | 고침. 호별 색인으로 O(1) |
| D12 | 받는 쪽 re-INVITE·UPDATE 중복, 복잡도 상한 없음 | 고침. `ua/inusage.go`(`answerOffer`, `rejectConflict`, `respondFinal`). 복잡도 30 초과 함수 6개(vbgw main 61, decodeBody 42, sdp line 37, ParseRTCP 34, vbgw-media main 34, reqcheck 37)를 모두 30 이하로. golangci에 `gocyclo`(min 30, 시험 파일 제외) |
| F9, F10, F11 | 변이에도 통과하는 약한 시험 | 보강. 두 번째 180, 491과 재개, 481이면 양쪽 종료, 레그 상한 503, 음성 캐시 상한, DNS 질문 확인, UAS early Replaces, 봇 큐가 가장 오래된 것을 버림, 16000바이트 오디오 상한. 단 RFR-018 UAS early 481 시험은 early UAS 대화가 표에 없어 조건을 지워도 통과한다(아래 남은 것) |
| F12 | 드레인 단계 조율과 기본값의 단위 시험이 없다 | 고침. `windStages`·`stageName`을 떼어 시험. mctl Dead, 임대, Timer C 기본값 시험 |
| F13 | HAA-003의 "관리 요청으로 드레인"이 없다 | 고침. vbgw·sipproxy `POST /drain`(SIGTERM과 같은 경로) |
| VBG-007 | 봇이 끊을 때 동작을 바꾸는 설정이 없다 | 고침(D-38). `vbgw -bot-hangup <URI>`. 기본은 BYE |
| B2B 실패 처리 | (F 보강 중 발견) 다른 레그의 491을 UAC가 재시도했다. 우리 레그 상한 503이 B 실패처럼 매핑됐다 | 고침. `ReinviteOpts.NoRetry`로 491을 바로 돌려준다. 레그 상한 503은 Retry-After를 붙이고 매핑하지 않는다 |
| V4 잔여 | DNS serve-stale 없음, resolve 지표가 `/metrics`에 없음 | 고침. DNS 서버가 모두 답하지 않으면 만료된 값을 1시간까지 쓴다(RFC 8767). `Resolver.Collect` |
| V9 | 잘못된 플래그가 panic으로 끝나거나 조용히 무시된다 | 고침. 잘못된 -dns/-listen, -shards < 1, 모르는 -log는 종료 코드 2 |
| V11, V12 | 지표·로그 정리 | 고침. `vbgw_mctl_rtt_seconds` 히스토그램, 드레인·미디어 연결·Replaces·전환 거부 카운터, vbgw-media `-admin`(/healthz /readyz /metrics, 표준 라이브러리만, D-24 유지), 시작·연결·드레인 로그는 stderr JSON |
| V13 | 운영자용 drain 도구, sizing.md M4 내용 | 고침. `POST /drain`. sizing.md M4 장(두 프로세스, 호당 자원) |
| V14 | P1 경로를 CI 스모크가 시험하지 않는다 | 고침. `test/smoke/vbgw_config.py`(시작 검사, admin 경로, POST /drain, JSON 로그). CI 스모크 10개 |

남은 것:

- RFR-018 UAS early 481 시험이 조건을 확인하지 못한다. early UAS 대화를 표에 올리는 구조 변경이 필요해 M5에서 본다.
- 복잡도 15 초과 비시험 함수는 44개로 그대로다(30 초과는 0). 상한 30은 CI가 지키고, 새 코드는 15를 목표로 한다.
- 녹취 보존 기간 삭제는 운영 절차(cron 등)로 한다(D-38).

## 4. 검수 뒤 측정 (2026-12-02)

| 항목 | 값 |
|---|---|
| 시험 | 함수 662개(+19), 퍼저 15개. `go test -race -count=2 ./...` 23개 패키지 통과 |
| 스모크 | CI 스모크 9개(echobot 4, vbgw 4, sipproxy 1) 통과 |
| 요구사항 | `reqcheck -strict`: 633/633 |
| 커버리지 | 패키지 교차 89.1 %(CI 하한 80 %) |
| 정적 검사 | `go vet`, gofmt 0건. golangci-lint는 이 작업 공간에 없어 CI에서 확인한다 |

P2 처리 뒤(D-38, `m4-p2`):

| 항목 | 값 |
|---|---|
| 시험 | 함수 694개(+32), 퍼저 15개. `go test -race ./...` 통과 |
| 스모크 | CI 스모크 10개(echobot 4, vbgw 5, sipproxy 1) 통과 |
| 요구사항 | `reqcheck -strict`: 633/633 |
| 커버리지 | 패키지 교차 89.4 % |
| 정적 검사 | `go vet`, gofmt, golangci-lint v2.5.0(gocyclo min 30 포함) 0건 |
