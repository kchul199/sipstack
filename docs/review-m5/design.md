판정: 조건부 승인 — 게이트를 막는 구조 결함(P0)은 없지만, 재현된 P1 6건(종료 때 CDR 패닉, 등록 상태를 뒤집는 지난 트랜잭션, ICE 경로의 이중 진실, rtcp-mux에서 SRTCP 문맥 경합, RPID의 신뢰 경계 우회, 낡은 architecture.md)을 게이트 전에 고쳐야 한다.

검토 방법: `/tmp/rv-design`(m5-gate, HEAD f15ba3c 복사본)에서 `git diff 7640c58 HEAD` 범위만 봤다. CLAUDE.md, `docs/architecture.md`, `docs/m5-plan.md`, `docs/decisions.md`(D-39~D-46)를 먼저 읽고, 새 패키지(sbc, cdr, srtp, stun, internal/wsframe, internal/adminapi)와 지정 파일(ua/register.go, ua/info.go, ua/hop.go, transport/ws.go, transport/keepalive.go, b2b/cdr.go·info.go·profile.go·ice.go·admin.go, proxy/sbc.go, media/ice.go·srtp.go)을 코드로 읽었다. 함수마다 어느 고루틴이 부르는지(샤드, mctl 콜백, 전송 읽기 고루틴, 타이머, HTTP 핸들러)를 따라가며 샤드 소유, 차단, 수명, 이중 상태를 봤다. 의심 가는 것은 복사본에 작은 시험(`zz_repro_test.go`)을 만들어 재현했고, 재현한 뒤 지웠다(복사본 `git status` 깨끗함). depcheck은 변이(b2b에 `srtp` import를 넣고 표 한 줄 수정)로 무엇을 잡고 무엇을 놓치는지 확인했다. 복잡도는 golangci-lint gocyclo(기준 16)로 바뀐 파일만 걸렀다. `go test -race -count=1`을 손댄 패키지 전부(sbc, cdr, srtp, stun, internal/wsframe, internal/adminapi, internal/certs, ua, transport, transaction, b2b, proxy, media, mediasrv, mctl, obs, sdp, vbg/..., test/depcheck, cmd/vbgw, cmd/vbgw-media)에 돌렸고 모두 통과했다. 기존 시험은 아래 결함들을 건드리지 않는다.

## 발견 사항

| ID | 심각도 | 파일:줄 | 내용 | 실패 시나리오 | 제안 |
| --- | --- | --- | --- | --- | --- |
| D1 | P1 | cdr/writer.go:121-143, 147-151; b2b/cdr.go:187-192; cmd/vbgw/main.go:318-325 | `Close`가 `w.q`를 닫은 뒤에 `Emit`이 오면 `select { case w.q <- b: ... default: }`에서 "send on closed channel"로 패닉한다(`default`는 닫힌 채널을 막아 주지 않는다). `releaseA`는 레코드를 mctl `ReleaseQ` 콜백 고루틴에서 내보내고, `shutdown`은 `st.Stop` 직후 바로 `cdrW.Close`를 부른다. 그래서 종료 무렵 끝난 호의 콜백이 Close 뒤에 도착할 수 있다. | 드레인 끝에 `shutdownAll`이 BYE를 보내고, 응답이 와서 `finish`→`ReleaseQ`가 실행된다. 미디어 프로세스가 늦거나(타임아웃 뒤 콜백) 종료 중 mctl이 끊기면(`fn(nil,"")`) 콜백이 `Close` 뒤에 `Emit`을 부르고, 프로세스가 패닉으로 끝난다. 그러면 종료 코드가 0이 아니고 그 호들의 CDR도 남지 않는다. **재현함**: cdr 패키지에서 `Close` 뒤 `Emit`이 패닉. | `Writer`에 `closed atomic.Bool`과 RWMutex(또는 닫는 쪽만 잡는 잠금)를 두고, 닫힌 뒤의 Emit은 `Dropped`(또는 `LateDropped`)로 센다. `shutdown`은 진행 중인 `ReleaseQ` 콜백을 WaitGroup으로 기다리거나 짧게 유예한 뒤 Close한다. |
| D2 | P1 | ua/register.go:266-281, 481-492, 468-478 | `Registration`은 `r.ref`를 저장만 하고 `OnResponse`/`OnTimeout`/`OnTransportError`에서 그 이벤트가 **현재** REGISTER 트랜잭션의 것인지 확인하지 않는다. 동시에 둘이 진행되는 일은 흔하다(갱신 중 flow 실패, 인증 재시도, `Stop`). 늦게 온 이벤트가 최신 상태를 덮어쓴다. | 갱신 REGISTER #2가 떠 있는 동안 keepalive가 실패한다. `flowFailed`가 #3을 보내고 #3이 200으로 `registered`, outbound=true가 된다. 이어서 #2의 Timer F가 `txLost`→`failed`를 부른다. 상태가 `failed`, outbound=false가 되고, 갱신 타이머가 백오프 타이머로 바뀐다. REG-019 때문에 `/readyz`가 "registration"으로 바뀌어 앞단이 노드를 빼고, B 레그 Contact의 `;ob`도 사라진다. **재현함**(ua 단위 시험: 마지막 상태 `failed`). 같은 이유로 `Stop` 중 이전 갱신의 200이 `finishStop`을 먼저 불러 해제 응답 전에 `done`이 실행된다(코드 읽기). | TU 콜백에서 `tx`가 `r.ref`의 트랜잭션인지(또는 응답의 CSeq가 `r.cseq`인지) 확인하고, 아니면 버린다. 상태 전이는 "현재 트랜잭션"에서 온 이벤트만 일으키게 한다. |
| D3 | P1 | media/ice.go:114-119; mediasrv/server.go:468-473; media/session.go:319-326, 554-557 | 미디어 목적지를 세 곳이 따로 정한다: `ICE.nominated`, `Session.remote`(SDP 기본 후보, `SetRemote`), 래칭. 대화 중 re-INVITE(보류·재개, 세션 타이머 갱신)는 `apply`→`applyICE`(자격 같음, 재시작 없음)→`SetRemote(SDP c=)`를 부른다. 이때 `Session.remote`는 SDP 주소로 돌아가지만 `ICE.nominated`는 그대로다. `Handle`은 `src != a.nominated`일 때만 다시 지명하므로, 그 뒤 USE-CANDIDATE가 와도 경로가 돌아오지 않는다. | ICE-lite 레그(SDP 기본 후보 ≠ 지명 경로)가 같은 ICE 자격으로 re-INVITE를 보내면, 우리 RTP는 SDP 기본 주소로 나간다. 지명 경로에서 오는 RTP는 기본 `LatchDrop`이라 `RxBadAddr`로 버려진다. 동의 점검은 `nominated` 기준이라 계속 통과하므로, 호가 끊기지 않은 채 소리만 없다. **재현함**(media 시험: 재INVITE 뒤 `s.remote`=SDP 주소, 지명 경로 RTP 버림). | 원격 주소를 하나의 소유자로 모은다. 예를 들어 `SetRemote`는 ICE 에이전트가 있고 지명된 경로가 유효하며 재시작이 아니면 원격을 바꾸지 않게 하거나, `Restart`가 재시작 여부를 돌려주어 `apply`가 재시작일 때만 SDP 주소를 쓰게 한다. ICE 카운터(`Checks`, `BadAuth`, `RoleConflicts`, `Unknown`)는 어디서도 읽지 않으므로 지표로 내보낸다. |
| D4 | P1 | media/srtp.go:18-21, 86-94; media/session.go:782-787; media/session_rtcp.go:115-131 | 설계 주석은 "`rxRTCP`는 RTCP 고루틴만 쓴다"고 하지만, rtcp-mux를 켜면 RTP 읽기 고루틴도 `demux`→`handleRTCP`→`unprotectRTCP`로 같은 `rxRTCP` 문맥과 `cbuf`를 쓴다. `rtcpLoop`는 mux에서도 port+1을 계속 읽는다. `handleRTCP`의 출발지 검사(`want`=RTP 원격)는 두 포트에 똑같이 통과한다. | 상대(또는 상대 주소를 위조한 UDP)가 SRTCP를 RTP 포트와 RTP+1 포트에 함께 보내면, 두 고루틴이 HMAC 상태, 재생 창, 복호 버퍼를 동시에 쓴다. 인증 실패가 나거나 재생 창이 깨지고, Go 메모리 모델상 정의되지 않은 동작이다. **재현함**: `go test -race`에서 `srtp.(*Context).tag`의 DATA RACE(readLoop와 rtcpLoop). | mux일 때는 `rtcpLoop`가 패킷을 버리게 하거나(또는 RTCP 소켓을 닫거나), 수신 SRTCP 문맥을 `txc`처럼 뮤텍스로 감싼다. "문맥마다 사용자 하나" 불변식을 시험으로 고정한다. |
| D5 | P1 | b2b/profile.go:32-41; ua/identity.go:187-193; ua/uac.go:310-313 | 발신자 신원의 신뢰 경계가 두 곳에 있다. PAI는 ua가 `StripPAI`로 TrustedPeers 밖에서 지우지만, 프로파일 `pai+rpid`가 b2b에서 붙이는 `Remote-Party-ID`(PAI 값으로 만듦)는 아무도 지우지 않는다. | B 레그 트렁크의 프로파일이 asterisk나 `pai+rpid`이고 다음 홉이 신뢰 영역 밖이면, PAI는 지워지지만 같은 번호가 RPID로 나간다. Privacy: id인 호도 `privacy=full` 표시만 붙고 번호는 그대로 나간다. **재현함**(b2b 시험에서 UAC TrustedPeers를 비우자 `PAI present: false, RPID present: true`). | RPID도 `StripPAI`와 같은 판단을 받게 한다. 신원 헤더 목록을 ua 한 곳에 두거나, `Edit`/`StripOut` 뒤에 ua가 신원 헤더를 일괄 검사한다. Privacy: id면 RPID를 만들지 않는다. |
| D6 | P1 | docs/architecture.md 전체; docs/m5-plan.md 6장; b2b/b2b.go:304 | 구조 문서가 M5를 반영하지 않는다. 그림에 새 패키지가 없고, TLS/WS가 "다음(회색)", REGISTER가 "미구현(빨강)"으로 남아 있다. 3장 의존 규칙도 실제 depcheck 표와 다르다. m5-plan 6장은 "sbc를 ua가 쓴다", "stun을 ua가 쓴다"고 적었지만 실제로는 ua가 sbc를 쓰지 않고 stun은 transport가 쓴다. b2b 주석 "b2b does not import obs"도 이제 틀리다(admin.go, cdr.go가 obs를 쓴다). | 게이트의 다섯 관점 검수와 이후 작업자가 낡은 그림과 규칙을 기준으로 판단한다. 예를 들어 "vbgw가 stun을 링크해도 되나"(D-24)에 대한 근거가 문서에 없다. 재현 대상 아님(문서 대조). | 아래 "architecture.md에 빠진 것" 목록대로 1·2·3·4장을 갱신하고, m5-plan 6장 표를 실제 의존으로 고친다. |
| D7 | P2 | b2b/bleg.go:57-61; ua/uac.go:120-123, 310; ua/uacauth.go:103 | `InviteOpts.Edit`는 "인증 재시도 때마다 다시 실행"되는 훅인데, b2b의 Edit 클로저가 실행될 때마다 `st.numbers`에 번호 변환을 추가하고 SBC 규칙 카운터를 올린다. 멱등이 아닌 부수효과가 훅 안에 있다. | B 레그 트렁크가 407로 인증을 요구하면 CDR의 `numbers`에 같은 변환이 두 번 남고, `sbc_rule_hits_total`도 두 배로 센다. **재현함**(b2b 시험: `numbers` 2건). | Edit은 메시지만 바꾸게 하고, 변환 결과 기록은 첫 실행에서만 하거나(플래그) placeB에서 한 번 계산해 둔다. |
| D8 | P2 | b2b/cdr.go:29-33, 187; b2b/info.go:17-22, 42, 69; ua/hop.go:19-55; transport/keepalive.go:27-40 | 선택 인터페이스를 타입 단언으로 확인하고, 없으면 조용히 기능을 줄인다. `qualityReleaser`가 없으면 CDR 품질이 비고, `dtmfMedia`가 없으면 숫자가 소리 없이 사라진다(카운터 없음). `hopSender`/`ackToSender`가 없으면 고정된 TLS 홉도 스택 기본 전송(평문)으로 간다. 지금은 운영 구현(MediaPool, MctlMedia, Stack, lateStack, sendTo)이 모두 갖추고 있지만, 래퍼 하나만 빠뜨려도 컴파일러가 잡지 못한다. 실제로 cmd/vbgw의 `lateStack`은 이를 위해 메서드를 손으로 더했다. | 래퍼(지표용 데코레이터 등)를 새로 넣으면 TLS 다이얼로그 안 요청이 평문으로 나가거나, DTMF와 CDR 품질이 사라진다. 시험은 통과한다. 재현하지 않음(코드 읽기, 구현자 목록 grep). | `Media` 인터페이스에 `ReleaseQ`, `DTMF`, `DigitIn`을 넣고, `Client`/`Requester`에 `SendHop`/`SendACKTo`를 넣는다. `var _ Media = (*MediaPool)(nil)` 같은 컴파일 시점 단언을 둔다. 고정된 홉인데 보낼 수단이 없으면 오류를 낸다(낮추지 않는다). |
| D9 | P2 | test/depcheck/depcheck_test.go:129-134 | vbgw-media는 허용 목록으로 검사하지만, vbgw는 금지 목록(media, mediasrv, vbg, bot)으로만 검사한다. M5에서 생긴 미디어 코드 `srtp`가 금지 목록에 없다. `stun`은 transport를 거쳐 vbgw에 링크되는데, 이를 허용한다는 결정이 문서에 없다. | 누군가 b2b 표에 `sipstack/srtp`를 더하고 import하면 vbgw가 SRTP 코드를 링크하는데도 depcheck이 통과한다(D-24 위반). **재현함**(변이: depcheck 통과, `go list -deps ./cmd/vbgw`에 `sipstack/srtp`). | vbgw도 허용 목록으로 바꾸거나 금지 목록에 `srtp`를 더한다. stun은 "SIP keepalive용, D-24 예외"로 표 주석과 architecture.md에 적는다. |
| D10 | P2 | sbc/engine.go:298-312; internal/tlsflag/tlsflag.go:92-97; cmd/sipproxy/main.go:307-311; cmd/vbgw-media/main.go:343; internal/adminapi/adminapi.go:66-89 | 다시 읽기의 진실이 둘이다. SIGHUP은 패키지마다 따로 구독하고, 그중 하나는 라이브러리 `sbc`가 os/signal로 직접 구독한다. `POST /reload`는 cmd가 만든 `Item` 목록으로 다시 읽는다. 대상 목록이 두 곳에서 따로 관리되고, 두 경로가 동시에 돌 수 있다. | 새 다시 읽기 대상을 한쪽에만 등록하면 SIGHUP과 `/reload`의 동작이 달라진다. 지금은 일치하는 것을 확인했다. 재현 대상 아님. | cmd에 SIGHUP 처리 하나를 두고, 그것이 `adminapi.Reload(items)`를 부르게 한다. `sbc.WatchHUP`은 없앤다(라이브러리에서 os/signal 제거). |
| D11 | P2 | b2b/bleg.go:148 | `OnAnswered`가 `st.ended` 검사보다 먼저 `attemptCode(200)`을 부른다. `releaseA`가 만든 레코드는 `st.attempts`의 배열을 공유하고 mctl 콜백 고루틴에서 마샬된다. 끝난 호에서 OnAnswered가 오면 샤드 쓰기와 CDR 읽기가 경합한다. | CANCEL 경합은 `settle2xx`가 OnAnswered를 부르지 않아 막힌다. 다른 경로는 찾지 못했다(잠재). 재현 시도했으나 경로가 없어 재현 안 됨. | `attemptCode`를 ended 검사 뒤로 옮기고, `record`에서 `attempts`를 복사해 레코드가 샤드 상태와 배열을 공유하지 않게 한다. |
| D12 | P2 | ua/register.go:186-194 | `Stop`이 `RegRegistering`(첫 REGISTER가 진행 중) 상태면 바로 `done`을 부르고 끝난다. 그 뒤 진행 중이던 REGISTER가 200을 받으면 바인딩이 레지스트라에 Expires(기본 3600초) 동안 남는다. | 시작 직후 SIGTERM이 오면 해제 REGISTER(REG-020)가 나가지 않는다. 재현하지 않음(코드 읽기). | 진행 중 트랜잭션이 있으면 그 결과를 기다렸다가 Expires 0을 보내거나, D2의 "현재 트랜잭션" 처리와 함께 정리한다. |
| D13 | P2 | sbc/engine.go:116-142, 196-207, 218-236 | `Engine.mu` 하나를 모든 샤드가 INVITE마다(Admit), 거부마다, 규칙 적중과 헤더 제거마다(`inc`, 키는 문자열 연결로 만든다) 잡는다. `Collect`도 그 잠금 안에서 맵 전체를 복사한다. 샤드를 늘려도 SBC 경로가 직렬화된다. 네트워크를 기다리지는 않으므로 차단 규칙 위반은 아니다. | 높은 CPS에서 샤드 간 잠금 경합이 생기고, 스크레이프 중에는 지연이 튄다. 재현하지 않음(벤치 없음). | 카운터는 트렁크별 `atomic.Uint64` 구조체(규칙 로드 때 만듦)로 바꾸고, 슬롯 계수만 트렁크별 잠금이나 원자 연산으로 한다. |
| D14 | P2 | transport/ws.go:318-325; transport/tcp.go:481 | Conn ID가 없는 WS 송신마다 `wsConnTo`가 전체 연결 맵을 선형으로 훑고, 그동안 전송 전역 `t.mu`를 잡고 있다. 샤드와 읽기 고루틴이 모두 이 잠금을 쓴다. | 브라우저 연결이 수천 개면 송신마다 O(N) 탐색을 잠금 안에서 한다. 재현하지 않음. | `remote → conn` 색인 맵을 `register`와 `close`에서 함께 관리한다. |
| D15 | P2 | cmd/vbgw/admin.go:45-60 | `DELETE /calls/{id}`가 1초 안에 답을 못 받으면 503 "shard busy"를 돌려주지만, 게시한 `EndCall`은 나중에 실행되어 호를 끊는다. 운영자는 실패로 보고 다시 시도하지만, 실제로는 호가 끝난다. | 샤드가 바쁠 때 API 응답과 결과가 어긋난다. 감사 로그도 503으로 남는다. 재현하지 않음. | 503 대신 202 "queued"로 답하거나, 그런 경우를 문서에 "결과 미확정"으로 적는다. |
| D16 | P2 | (gocyclo) cmd/vbgw/main.go:86 `main` 30, cmd/sipproxy/main.go:74 `main` 30, media/session.go:537 `handle` 27, transport/tcp.go:609 `readMessage` 27, vbg/ws/ws.go:130 `Dial` 27, sbc/rules.go:191 `compileTrunk` 26, b2b/bleg.go:147 `OnAnswered` 22, transport/ws.go:178 `wsRead` 21, internal/wsframe/wsframe.go:95 `ReadFrame` 21, cmd/vbgw/register.go:88 `regConfig` 20, media/ice.go:70 `Handle` 19, cdr/writer.go:303 `hookLoop` 19 | 두 실행 파일의 `main`이 CI 상한 30에 딱 걸려 있어, 플래그 하나만 더해도 CI가 깨진다. 새 코드 다수가 목표치 15를 넘는다. | 다음 기능 추가 때 CI 실패. 재현함(golangci-lint gocyclo 기준 16). | `main`의 설정, 연결, 관리 API 조립을 함수로 나눈다. `compileTrunk`는 필드별 컴파일러로, `handle`은 demux, 주소 검사, 복호 단계로 나눈다. |

### architecture.md에 빠진 것 (D6 상세)

1. **1.1 패키지 그림**
   - 새 노드가 없다: `sbc`, `cdr`, `srtp`, `stun`, `internal/certs`(`certtest`), `internal/tlsflag`, `internal/wsframe`, `internal/adminapi`, `tools/mkcert`.
   - `transport`의 "TLS, WebSocket(SIP)"가 아직 `next`(회색)다.
   - "REGISTER, NAT"가 `gap`(빨강)으로 남아 있다. 등록 클라이언트와 Outbound는 구현됐고 레지스트라만 없다.
   - M5 색 범례가 없다.
2. **그림의 의존 화살표**
   - b2b → sbc, cdr, obs
   - proxy → sbc
   - transport → internal/certs, internal/wsframe, stun
   - media → srtp, stun
   - mediasrv → srtp
   - vbg/ws → internal/wsframe
   - cdr → obs, internal/adminapi → obs
   - internal/tlsflag → internal/certs, transport
   - cmd/vbgw → sbc, cdr, internal/adminapi, internal/tlsflag, auth, sdp
   - cmd/sipproxy → sbc, internal/adminapi, internal/tlsflag
   - cmd/vbgw-media → srtp, internal/certs
3. **2장 표**
   - M5 행이 "미정"으로 한 줄뿐이다. 다음 내용이 빠졌다:
     - TLS(transport, 인증서 다시 읽기)
     - WS(transport, wsframe 공유)
     - SDES는 sdp, SRTP는 srtp와 media
     - ICE-lite(sdp, media, stun)
     - SBC(sbc를 b2b와 proxy에 붙임. proxy의 `max_calls`는 진행 중 INVITE 수다, D-45)
     - 은닉 토큰과 키 파일
     - CDR(b2b가 만들고 cmd가 연다)
     - 관리 API(obs와 adminapi)
     - 벤더 프로파일(sbc.Profile을 b2b B 레그에 적용)
     - 등록과 Outbound(ua/register, transport keepalive)
   - REG 행의 "미구현"을 고쳐야 한다.
4. **3장 의존 규칙**
   - 위 2의 화살표를 적는다.
   - vbgw-media 허용 목록(srtp, stun, internal/certs, internal/wsframe)을 적는다.
   - vbgw가 stun을 링크하는 이유(SIP Outbound keepalive)와 D-24와의 관계를 적는다.
   - "b2b는 obs를 쓰지 않는다"는 전제가 깨졌으니 정정한다.
5. **4장 신호·미디어 경계**
   - mctl로 넘어가는 새 데이터: SDES 키 재료(SRTPArgs, 키 비노출 규칙), ICE 자격(ICEArgs), 해제 결과의 품질(ReleaseResult가 CDR-010으로 감), DTMF 이벤트(EvDTMF, DigitIn, INFO 연동).
   - 미디어 목적지의 소유(SDP, ICE 지명, 래칭. D3 해결 뒤의 규칙).
6. **고루틴과 소유 규칙**
   - 관리 API는 `PostShard`/`Post`로 샤드에 들어가고 1초 제한이 있다.
   - CDR `Emit`은 샤드나 mctl 콜백에서 부르고, 큐만 쓴다.
   - 등록은 샤드 0에 있고, Call-ID를 그 샤드에 떨어지게 만든다.
   - keepalive 콜백은 post로 샤드에 돌아온다.
   - SIGHUP과 `/reload`의 관계도 적는다.
7. **1.2 배치**
   - 관리 API(토큰, TLS, mTLS)
   - CDR 수집기 훅
   - 브라우저 WS 단말
   - 등록 트렁크(레지스트라)
   - proxy 노드들이 함께 쓰는 은닉 키 파일(D-45)

## 건전한 부분

- **계층과 depcheck**
  - 새 패키지가 모두 표에 등록됐다.
  - `srtp`, `stun`, `internal/wsframe`, `internal/certs`는 표준 라이브러리만 쓰는 잎 패키지다.
  - vbgw-media의 전이 의존이 허용 목록으로 갇혀 있다. 변이로 확인했다: 표에 없는 import는 `TestPackageDependencies`가 잡는다.
  - proxy는 여전히 ua를 쓰지 않고, sbc는 syntax만 쓴다.
  - `go.mod`에 외부 모듈이 없다.
- **샤드를 막지 않는 설계가 대체로 지켜졌다**
  - 등록의 DNS는 시작할 때 샤드 밖에서 끝낸다.
  - REGISTER의 Call-ID를 샤드 0에 떨어지게 만들어 TU 콜백이 같은 샤드에 온다.
  - 갱신과 keepalive 타이머는 샤드 스케줄러를 쓰고, Ping 결과는 `post`로 샤드에 돌아온다.
  - UDP Ping은 상한(1024)이 있는 대기 표와 한 번만 부르는 콜백을 쓴다.
  - CDR은 샤드에서 마샬과 큐 넣기만 하고, 파일과 HTTP는 writer와 hook 고루틴이 맡는다. 큐 상한이 있고 넘치면 버리고 센다. 훅 재시도는 상한이 있는 백오프이고 `stop`으로 끊긴다.
  - mctl `DoAsync`는 시간 제한이 있어 콜백이 반드시 한 번 온다.
- **관리 API**
  - 호 목록과 강제 종료를 샤드로 게시하고, 버퍼가 있는 채널과 1초 제한을 써서 고루틴이 새지 않는다.
  - 토큰을 상수 시간으로 비교하고, 본문과 속도에 상한이 있으며, 감사 로그에 토큰이나 본문을 남기지 않는다.
  - `/config` 마스킹은 obs 한 곳에 있다.
- **SBC**
  - 규칙은 `atomic.Pointer`로 한 번에 바꾸고, 실패하면 이전 규칙을 유지한다(SBC-024).
  - 받아들인 호는 트렁크 포인터를 끝까지 들고 간다(SBC-025).
  - 슬롯 해제는 `sync.Once`로 멱등이다.
  - proxy는 `defer`와 `gc`로 모든 조기 응답 경로에서 슬롯을 돌려준다.
  - `LogOK` 표는 상한이 있다.
- **은닉 토큰(D-45)**
  - AES-GCM을 쓰고, 두 키를 `atomic.Pointer`로 교체한다.
  - 키 파일 권한을 검사한다.
  - 토큰 길이에 상한이 있다.
- **WebSocket**
  - 프레이밍(`internal/wsframe`)을 vbg/ws와 transport가 함께 쓴다(WSK-012).
  - 업그레이드 요청 크기, 메시지 크기, 핸드셰이크 시간에 상한이 있다.
  - 실패 코드별 카운터가 있다.
  - 우리가 WS를 다이얼하지 않는다는 규칙이 오류(`ErrWSNoConn`)로 드러난다.
- **SRTP**
  - 키를 `atomic.Pointer`로 교체한다. 같은 키면 문맥(ROC, 재생 창)을 유지한다.
  - 송신 RTCP 문맥은 잠금으로 보호한다.
  - 실패 종류별 카운터가 있다.
  - mux가 아닐 때는 "문맥마다 사용자 하나"가 성립한다(D4는 mux일 때만).
- **ua 확장**
  - `Dialog.Hop()`이 TLS 다이얼로그 안에서 낮추지 않는다(no downgrade). 같은 상대면 받은 연결을 다시 쓴다.
  - INFO 처리는 기존 대화 중 요청 계층(`ownerSend`)을 다시 써서 샤드 소유 규칙을 그대로 따른다.
- **race 시험**: 손댄 패키지 전부에서 race 시험이 깨끗하다. 시험이 지정 파일의 요구사항 ID를 고루 덮는다.
