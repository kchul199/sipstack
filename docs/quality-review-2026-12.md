# 구현 품질 재검토와 개선 제안 (2026-12-01)

M1~M3 전체(검수 2차 수정 반영본)를 다시 측정하고 읽었다. 1차 검수(`review-m1-m3.md`)는 RFC·보안 결함 위주였고, 이번 검토는 코드 품질, 테스트, 운영, 작업 방식 관점이다.

## 1. 측정 결과

| 항목 | 값 | 판단 |
|---|---|---|
| 규모 | 소스 약 1.6만 행, 테스트 약 1.4만 행 (테스트/소스 0.9) | 좋음 |
| 외부 의존 | 없음 (`go.mod`에 require 없음), 계층 규칙은 `test/depcheck`가 강제 | 좋음 |
| 커버리지 (패키지 자체) | ua 85.8, transaction 84.6, transport 87.6, syntax 87.2, auth 87.1, media 94.2, sdp 93.5, bot 74.6 % | 양호. bot이 낮음 |
| 커버리지 (전체 교차) | 83.1 % | 양호 |
| 안정성 | `go test ./... -race -count=4` 전부 통과 | 좋음 |
| 요구사항 추적 | 448/448 (`reqcheck`) | 좋음 |
| 퍼저 | 10개. CI 야간 작업에는 5개만 등록 | 보강 필요 |
| 벤치마크 | 3개(G.711, RTP 파싱, 타이머 휠)뿐. SIP 파싱 측정치: INVITE 1건 6 µs, 55 alloc (2코어) | 보강 필요 |
| 정적 검사 (golangci-lint) | errcheck 28건(비테스트), 미사용 코드 7건, 복잡도 30 초과 3개 함수, gosec 106건(대부분 G115 정수 변환) | 정리 필요 |
| 큰 함수 | `UAC.onInviteResponse` 복잡도 33, `ParseRTCP` 34, `sdp parser.line` 34, `syntax.parseHead` 111행 | 분리 권장 |

## 2. 잘 된 점

- 계층 분리와 의존 규칙을 테스트로 강제한다. 샤드 고루틴이 상태를 소유해 잠금이 거의 없다.
- RFC 벡터(4475, 5118), 퍼징, 가상 시계 기반 타이머 테스트, 일부 변이 검사까지 갖췄다.
- 결정 기록(D-1~D-15)과 요구사항 ID 태그로 "왜 이렇게 했는가"를 따라갈 수 있다.
- 로그 마스킹이 기본으로 켜져 있고, 원문 덤프는 0700 디렉터리와 감사 로그가 있어야만 켜진다.

## 3. 발견 사항 (심각도 순)

### P0. 바로 고칠 결함

| # | 내용 | 영향 | 근거 |
|---|---|---|---|
| 1 | `Stack.SendRef`가 샤드에서 `NewClient`가 낸 오류(트랜잭션 상한 `ErrLimit` 등)를 버린다. 호출자는 성공한 `Ref`를 받는다 | 과부하 때 나가는 INVITE·BYE·UPDATE가 아무 알림 없이 사라진다. INVITE는 벨 타임아웃(180초)까지 걸려 있고, BYE는 `byeTx`에 남아 새고, 세션 갱신 UPDATE가 사라지면 호가 만료로 끊긴다 | `transaction/stack.go` 287행 |
| 2 | 운영 지표 누락. `Server.Stats`(인증 거부, TrustedPeers 거부, 세션 타이머 BYE, PRACK 시간 초과 등 30여 개), `UAC.Stats`(벨·CANCEL 시간 초과 포함), 미디어 `RxTimeouts`가 `/metrics`에 나오지 않는다. `UAC.Collect`는 있지만 일반 `uint64`를 다른 고루틴에서 읽게 되어 연결하면 경쟁 상태가 된다 | 실장비 시험과 운영에서 무엇이 실패했는지 숫자로 볼 수 없다 | `ua/server.go` 68행, `ua/uac.go` 841행, `cmd/echobot` 343행 |
| 3 | 앱이 `UpdateHandler`가 아니면 들어온 UPDATE를 `onOther`로 넘긴다. 세션 타이머를 협상해 놓고 상대가 SDP 없는 UPDATE로 갱신하면 그 요청이 거절된다 | 세션 타이머 사용 시 상대 구현에 따라 호가 끊길 수 있다 | `ua/update.go` 129행 |
| 4 | 관리 포트가 `http.ListenAndServe`라서 읽기 시간 제한이 없다 (gosec G114) | 느린 연결 몇 개로 관리 포트가 막힌다 | `cmd/echobot`, `cmd/echouas` |
| 5 | `ict.go`의 지연 CANCEL 전송 오류, `udp.go` 응답 전송 오류를 버린다 | 장애 원인이 로그에 남지 않는다 | errcheck |

### P1. 작업 방식

| # | 내용 | 제안 |
|---|---|---|
| 6 | 버전 관리가 없다. 클라우드 작업 공간과 내 컴퓨터의 `sipstack` 폴더가 수동 복사로 맞춰지고 있다. 이미 어긋나 있다: 컴퓨터에는 `docs/callbot-requirements.md`, `callbot-rfcs.md`가 있고 작업 공간에는 없다. `.github/workflows/ci.yml`은 있지만 저장소가 없어 한 번도 돌지 않았다 | git 저장소(가능하면 비공개 GitHub)를 만들고 그것을 원본으로 삼는다. 이후 변경은 커밋 단위로 남기고 CI가 매번 검사한다 |
| 7 | CI 범위가 좁다 | 빠진 퍼저 5개(SDP, RTP, RTCP, 지터, 세션 헤더) 추가, golangci-lint(errcheck·staticcheck·unused·gosec 일부) 추가, echobot 스모크 3종 추가, 커버리지 하한(예: 80%) |
| 8 | 문서가 세 군데(저장소 `docs/`, Project, 클라우드 Docs)에 있고 클라우드 Docs는 M3 게이트와 검수 결과가 빠져 있다. README 상태표에 sdp·media·bot·auth 행이 없다. `requirements.md`는 112 KB 한 파일이다 | 원본을 저장소 `docs/` 하나로 정하고, Project와 클라우드 Docs는 요약·보고용으로만 쓴다. README 상태표 갱신. 요구사항 문서는 마일스톤별 파일로 나눈다 |

### P2. 설계와 테스트

| # | 내용 | 제안 |
|---|---|---|
| 9 | `ua` 패키지가 3.8천 행이고 `uac.go`가 898행이다. `Dialog`에 UAS·UAC 양쪽 상태 필드 37개가 섞여 있다 | 역할별 상태를 `uasState`/`uacState`로 떼고, `uac.go`를 발신·종료·취소·타이머로 나눈다. `onInviteResponse`는 응답 종류별 함수로 분리 |
| 10 | re-INVITE, UPDATE, 세션 타이머가 UAS용과 UAC용으로 각각 구현되어 있다 (`reinvite.go`/`reinvite_in.go`, `sesstimer.go`/`sesstimer_srv.go`). 이번 검수 지적 상당수가 한쪽만 고쳐진 형태였다 | 다이얼로그 안 요청 처리를 역할과 무관한 공통 계층으로 모은다. M4(B2BUA, 양쪽 레그) 전에 하는 것이 싸다 |
| 11 | 테스트되지 않은 경로: Digest nc 창이 가득 찼을 때 만료 nonce 정리(`checkNonceTime` 0%), 타이머 콜백 panic 시 종료 창(FLT), `bot.CheckOffer`(echobot 488 경로), IST/NIST `abort`, UAC·UAS의 `OnStray` | 경로마다 테스트 1개씩. FLT는 요구사항이라 우선 |
| 12 | 미사용 코드 7건(`UAC.srv`, `nextCS`, echouas `echoHost`, 테스트 헬퍼) | 삭제 |
| 13 | gosec G115 정수 변환 106건. 대부분 길이·포트처럼 범위가 이미 검사된 값이지만, RTP/RTCP 길이 필드처럼 외부 입력에서 온 값은 하나씩 확인이 필요하다 | 외부 입력 경로만 골라 검토하고, 안전한 곳은 주석으로 표시 |
| 14 | 벤치마크가 3개뿐이라 `sizing.md`의 수치를 회귀로 지킬 수단이 없다 | SIP 파싱, 트랜잭션 처리량, 호 설정 1건, 미디어 세션 20 ms 틱을 추가하고 CI에서 큰 퇴행만 경고 |

### P3. 제품 관점

| # | 내용 | 제안 |
|---|---|---|
| 15 | 실장비 시험이 한 번도 없다. 지금까지의 품질은 모두 자체 시험 기준이다. 상호운용 결함(헤더 해석 차이, SDP 변형, 세션 타이머 동작)은 실장비에서만 드러난다 | M4 착수 전에 실장비 첫 호, 세션 타이머, TCP·과부하 L 시험(TCP-007/014/015, LIM-002/003)을 하나의 체크리스트로 묶어 진행 |
| 16 | VBGW의 실제 연동 면(STT/TTS 스트리밍, 역압, 호당 고루틴·메모리 예산, 봇 서버와의 프로토콜)이 아직 설계되지 않았다. 지금의 `bot` API는 20 ms PCM 콜백이 전부다 | 콜봇 엔진과의 인터페이스(예: WebSocket/gRPC 스트림)를 M4 설계 항목으로 올리고, echobot을 그 인터페이스의 참조 구현으로 바꾼다 |
| 17 | IP 트렁크 접근 목록(`TrustedPeers`)이 비어 있으면 누구나 INVITE를 보낼 수 있다 | 운영 빌드에서는 비어 있으면 시작을 거부하거나 경고하고, 명시적 `-open` 옵션을 요구 |

## 4. 제안하는 진행 순서

1. **P0 1~5** (반나절~1일): 결함 수정과 회귀 테스트. 특히 1, 2는 실장비 시험 전에 필요하다. 시험 중 실패를 볼 수 있어야 하기 때문이다.
2. **P1 6~7** (반나절): git 저장소와 CI 가동. 이후 모든 변경이 자동 검사를 거친다.
3. **P3 15**: 실장비 시험. 결과로 나온 결함을 먼저 고친다.
4. **P2 9~10**: M4 설계와 함께 `ua` 구조 정리.
5. 나머지(P1 8, P2 11~14, P3 16~17)는 M4 진행 중 병행.

## 5. 처리 결과 (2026-12-01, P0·P1)

| # | 처리 | 확인 |
|---|---|---|
| 1 | 샤드가 클라이언트 트랜잭션을 만들지 못하면 TU의 `OnTransportError`로 알린다(가짜 `refusedTx`에 요청을 실어). UAC는 이 경로로 호 실패, BYE·UPDATE 정리를 이미 한다. 지표 `sip_client_refused_total` | `TestStack_RefusedClientIsReported` |
| 2 | `Server.Stats`, `UAC.Stats`를 atomic으로 바꾸고, 모든 카운터를 `sip_ua_server_events_total{event}`, `sip_uac_events_total{event}`로 내보낸다(필드를 더하면 자동으로 나온다). 미디어는 끝난 호의 카운터를 합산해 `sip_media_events_total{event}`. echobot·echouas에 연결 | `TestServerCollectAllCounters`, `TestSessionStatsAddToAndCollect`, echobot `/metrics` 확인(샤드 2개에 52줄) |
| 3 | `UpdateHandler`가 없어도 세션 타이머가 있는 다이얼로그의 본문 없는 UPDATE는 스택이 200으로 답한다. 세션 타이머를 켜면 Allow에 UPDATE를 넣는다 | `TestRefreshUpdateWithoutHandler` |
| 4 | 관리 포트를 `Admin.Server`(헤더 5초, 읽기·쓰기 10초, 유휴 60초, 헤더 16 KB)로 띄운다 | `TestAdminServerTimeouts` |
| 5 | 지연 CANCEL 실패는 로그와 `OnTransportError`로, UDP 쓰기 실패는 `sip_udp_tx_errors_total`로 남긴다. 나머지 무시한 오류(Close, 마감 설정)는 `_ =`로 의도를 표시 | golangci-lint 0건 |
| 6 | 작업 폴더를 git 저장소로 만들었다. GitHub 계정이 연결되어 있지 않아 원격 저장소는 아직 없다. 사본은 내 컴퓨터에 `sipstack.bundle`(git bundle)로 둔다 | `git log` |
| 7 | CI: 퍼저 10개 전부 야간 실행, golangci-lint 작업(`.golangci.yml`), 커버리지 하한 80 %, echobot 스모크 3종 | 로컬에서 각 명령 실행 확인 |
| 8 | README 상태표 갱신과 "문서 원본은 저장소 `docs/`" 원칙 명시. 요구사항을 `docs/requirements/` 장별 7개 파일로 나눔(요구사항 행 499개 보존, reqcheck 448/448) | reqcheck |

정적 검사 설정에서 뺀 것: G115(정수 변환, P2-13에서 외부 입력 경로만 따로 검토), staticcheck의 QF·문체 규칙. MD5 import, 재시도 지터용 `math/rand`, 덤프 파일 경로는 이유를 주석으로 달고 개별 예외 처리했다.
