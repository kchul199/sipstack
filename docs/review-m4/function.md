판정: 조건부 승인 — 호 흐름의 주 경로(브리지, CANCEL 글레어, REFER/Replaces, 드레인 단계, 미디어 손실)는 규격대로 동작하고 시험도 대체로 실제 결함을 잡는다. 다만 다중 미디어 프로세스 풀에서 정상 호를 끊는 결함과 자원 누수가 있고, 드레인 중 브리지된 상담사 호는 넘겨지지 않으며, 규격의 설정 항목 몇 개가 빠져 있어 P1 6건은 게이트 전에 고치기를 권한다.

검수 방법: `/tmp/function-work`, `/tmp/function-mut` 복사본에서 작업했다. 요구사항 45건을 표본으로 골라 `// req:` 시험을 읽었고, 그중 40건은 제품 코드를 일부러 망가뜨려(변이) 시험이 실패하는지 확인했다. 재현 시험은 복사본에만 두었다. 전체 `go test -race -count=3 ./...`는 22개 패키지 모두 통과했다.

## 발견 사항

| ID | 심각도 | 파일:줄 | 내용 | 실패 시나리오(구체적 입력→잘못된 결과) | 제안 |
| --- | --- | --- | --- | --- | --- |
| F1 | P1 (부하 시 정상 호가 끊김) | b2b/pool.go:58, 301-309; b2b/media.go:67 | 풀은 이벤트가 어느 프로세스에서 왔는지 확인하지 않고 B2BUA로 넘긴다. alloc이 시간 초과(500 ms)되어 다음 프로세스로 넘어가도 첫 프로세스에는 늦게 만든 레그가 남고, 그 레그의 임대가 끝나면 `released`가 같은 mid로 올라온다 | 미디어 2대. m1이 alloc에 500 ms 넘게 걸림 → 풀이 m2에 다시 할당하고 호는 정상 연결됨 → 32초 뒤 m1의 임대 만료 `released{reason:lease}`가 `OnEvent(callID, mid)`로 전달됨 → `OnMediaEvent` "released" → 정상 호 양쪽 BYE(`media_error`). 재현: m1 `mm.Timeout=1µs`, Lease 300 ms로 3/3 재현(m2에서 시작된 레그에 m1의 released가 도착) | 이벤트는 `p.where[mid]`가 보낸 노드일 때만 넘긴다(노드별 OnEvent 클로저). alloc이 시간 초과되면 그 노드에 `release`를 보낸다 |
| F2 | P1 | b2b/pool.go:397-405, 311-318 | alloc 응답 전에 호가 끝나면(CANCEL, 드레인 거절, 503) 풀은 `Release`를 할 수 없다(`where`가 아직 비어 있음). 그 뒤 응답이 오면 레그를 등록하고 `busy++`한다. 미디어에는 release를 보내지 않는다 | `p.Alloc("c-77-1")` 직후 `p.Release("c-77-1")` → 응답 뒤 `Busy()=[1 0]`, 미디어 calls 1(재현 시험 실패 확인). 미디어 포트는 32초 임대로 풀리지만, 풀의 `where/callOf/byCall`와 busy는 영영 남는다(lease `released` 이벤트도 지우지 않음) → 맵 누수, 부하 분산 왜곡(MCT-011) | Release 때 진행 중인 alloc을 표시해 두고 응답이 오면 바로 release를 보낸다. 노드의 `released` 이벤트로 `forget`한다 |
| F3 | P1 | b2b/drain.go:43-71(Drain은 1회), 103-120 | 드레인 대상은 SIGTERM 순간에 한 번만 고른다. 봇이 `shutdown`을 받고 `transfer{mode:"bridge"}`로 상담사에게 넘기면(vbgw-protocol 4장 "드레인 중에도 처리") 새 상담사 호는 hand-off(REFER+Replaces)를 받지 못하고, soft·hard 단계에서도 빠진다. 결국 상담사 상한(5분)에 안내 후 끊긴다 | 봇 호 → 드레인 → 봇 bridge 전환 → 상담사 200 → `WindBot`, `WindHard` 0건, REFER 0건(재현) → 5분 뒤 고객과 상담사의 통화가 강제 종료된다. D-36의 "상담사 호는 REFER+Replaces로 넘긴다"와 다르다 | 드레인 중에 B가 응답해 상담사 호가 되면 그때 `handOff`를 부른다(또는 드레인 중 bridge를 refer/attended로 바꾼다) |
| F4 | P1 (규격 누락) | b2b/b2b.go:747-752 | VBG-010 "봇 엔진이 세션 중 끊기면 정책(기본 BYE, **설정 시 전환**)"과 VBG-007 "봇이 끊으면 BYE(**설정으로 바꿀 수 있다**)"의 설정 항목이 없다. `bot_lost`는 무조건 BYE다. media-process.md:65, mctl-protocol.md:89에도 같은 정책이 적혀 있다 | 봇 엔진이 통화 중에 죽음 → 고객 호가 모두 안내 없이 끊김. 상담사로 넘기도록 설정할 방법이 없다. 시험(`TestBotAnswersAndHangsUp`, `vbg/e2e_test` VBG-010)은 기본 정책만 본다 | `Config.OnBotLost`(bye 또는 transfer 대상)를 더하고 시험을 추가한다. 아니면 요구사항과 규격을 고치고 decisions에 기록한다 |
| F5 | P1 (규격 위반) | proxy/*.go(PAI 처리 없음); ua/identity.go:184-192 | PAI-006 "신뢰하지 않는 상대로 나가는 요청과 응답에서 PAI를 뺀다(B2BUA, **proxy 포함**)". `StripPAI`를 부르는 곳은 `ua/uac.go:283`(UAC INVITE) 하나뿐이다. `proxy/`와 `cmd/sipproxy`에는 신뢰 목록도 PAI 제거도 없다. 주석("B2BUA and proxy code call it on every request and response")과 실제 코드가 다르다 | 신뢰 영역 밖으로 포워딩 → 고객 번호가 담긴 PAI가 그대로 외부에 나간다(RFC 3325 §5). `// req: PAI-006` 시험은 `StripPAI` 함수 단위 시험이라 proxy 경로를 검증하지 않는다 | proxy에 `TrustedPeers`를 두고 포워딩 요청과 응답에 `StripPAI`를 적용한다. proxy 시험을 추가한다 |
| F6 | P1 | b2b/b2b.go:818-824 | A 레그가 Replaces로 다른 샤드로 옮겨지면 `st.aDlg==nil`이다. 이때 봇이 번호 대상으로 `bridge` 전환을 요청하면 `st.aDlg.RemoteTarget.Host`에서 nil 역참조가 난다 | 봇 호를 PBX가 Replaces로 옮김 → 봇 `transfer{"target":"1002","mode":"bridge"}` → 샤드 패닉(복구되어 `Panics` 1 증가) → 봇은 `transfer_result`를 영영 받지 못한다(재현: 결과 0건). 프로세스는 죽지 않는다 | 호스트를 `remote[...]` 다이얼로그에서 얻거나, `aDlg==nil`이면 SIP URI 대상만 허용한다 |
| F7 | P2 | mediasrv/server.go:677; mediasrv/farewell.go:102 | 실제 데이터 경쟁: `release()`가 세션을 닫기 전에 `p.pos`를 읽고, tick 고루틴이 `pull()`에서 같은 값을 쓴다 | 부하 중 `-race -count=10` 실행에서 `TestShutdownAndFarewell`이 DATA RACE를 보고했다. 값은 통계에만 쓰이지만 CI race 실행을 흔든다 | `x.s.Close()` 뒤에 읽거나 `atomic.Int64`로 바꾼다 |
| F8 | P2 (불안정 시험) | mediasrv/farewell_test.go:88 외 | (a) `e.Sessions()`의 `s[0]`를 길이 확인 없이 읽는다 → 단독 실행 `-race -count=30`에서 1회 `index out of range` 패닉. (b) mediasrv 시험은 mctl Dead를 100 ms로 두고, media·mediasrv 시험은 고정 포트 대역을 열어 본 뒤 닫는다(검사와 사용 사이에 틈). 다른 `go test` 프로세스와 동시에 돌리니(CPU 2개) mediasrv 19건, media 2건(`TestRunPacing` 42 pkt/s, `TestCloseCleansUp` 포트 없음)이 실패했다. 단독으로 다시 돌리면 통과한다 | CI가 병렬이거나 느린 러너일 때 무작위로 빨간불이 켜진다 | `len(s)>0` 확인을 넣는다. 시험의 Dead를 늘리거나 가짜 시계를 쓴다. 포트는 OS가 고르게(0) 한다 |
| F9 | P2 (약한 시험) | b2b/b2b_test.go:291-377, legs_test.go | 변이에도 통과한 B2B 시험: B2B-005(중복 180 막기를 지워도 통과), B2B-012(491을 500으로 바꿔도, 재개 방향을 sendonly로 고정해도 통과: 491·재개 시험이 없음), B2B-010(원인 4가지 중 rx_silence 하나만 시험, 세션 타이머 종료를 무시하게 바꿔도 통과), B2B-016(503+Retry-After를 500으로 바꿔도 통과: 표 상한만 시험) | 해당 기능이 퇴행해도 CI가 잡지 못한다 | 시험 4개를 보강한다(두 번째 180 수신 0건 단언, 491 전달, 세션 타이머·481 원인, 상한 초과 503) |
| F10 | P2 (약한 시험) | resolve/resolver_test.go:249; resolve/client.go:154 | RSV-012 음성 캐시 상한 300초(NegMax를 30000초로 바꿔도 통과), RSV-023 질문 이름 검사(`Question.Name` 비교를 지워도 통과: ID만 시험) | 상한이나 위조 방어가 퇴행해도 잡지 못한다 | SOA 최소값 1000초 존으로 300초 상한 시험, ID는 맞고 질문이 다른 응답 시험을 추가한다 |
| F11 | P2 (약한 시험) | ua/replaces_test.go:62-96; vbg/session_test.go:179 | RFR-018 "4가지 코드" 중 "우리가 받은(UAS) early 다이얼로그는 481"은 시험이 없다(조건을 지워도 통과). VBG-004 "가장 오래된 것을 버림"은 새 프레임을 버리도록 바꿔도 통과한다. VBG-002 상한 16000바이트를 160000으로 바꿔도 통과한다 | 규격의 경계 조건이 퇴행해도 잡지 못한다 | 각 경계에 단언을 하나씩 더한다 |
| F12 | P2 | cmd/vbgw/main.go:322-395 | 드레인 단계 조율(soft 60초, hard 120초, 상담사 5분, 두 번째 신호, 17초 마무리)은 `gracefulStop`에만 있고 단위 시험이 없다(`stages()`도 없음). b2b 시험은 `Wind` 단계를 직접 부를 뿐이다. 기본 시간값 시험도 없다: mctl Dead 3초(D-29), 임대 32초(MCT-006), Timer C 185초. 30배로 바꿔도 모두 통과한다 | 시간 순서나 기본값이 퇴행해도 랩에서만 드러난다 | `gracefulStop`이 시계와 B2B 인터페이스를 주입받게 해서 시험한다. 기본값은 표 시험으로 둔다 |
| F13 | P2 | obs/admin.go:63-84 | HAA-003 "드레인(SIGTERM **또는 관리 요청**)" 중 관리 요청 경로(`/drain` 같은 것)가 없다 | 운영자는 SIGTERM으로만 드레인할 수 있다 | 관리 엔드포인트를 더하거나 요구사항 문구를 고친다 |

알려진 한계 재확인(새 발견으로 세지 않음): 포킹된 두 번째 2xx 정리(m4-gate 4장), 장비 Replaces 미지원 시 상담사 5분 상한, 시그널링 SIGKILL 시 호 손실, 24시간 소크(D-35).

## 표본 요구사항과 변이 결과 (45건)

- **변이를 잡음(시험이 실제로 증명함):** RSV-008(가중치), RSV-010(503, 시간 초과 뒤 다음 서버), RSV-011, RSV-023(ID), RSV-024(9단계), RFR-006(id 불일치 481), RFR-008, RFR-010(60초), RFR-017(두 헤더 400), RFR-018(603, 486), PAI-002, PAI-003, PAI-004, B2B-009, ANC-003, ANC-004, ANC-005, ANC-007, MCT-006(갱신), MCT-009, MCT-010(세대), VBG-002(배수), VBG-011, VBG-012, VBG-013, VBG-015, VBG-018, VBG-021, PRX-002, PRX-010, PRX-012, FRK-004, FRK-005(6xx, 인증 합치기), FRK-007(1xx 재시작).
- **변이가 살아남음(약한 시험, F9~F12):** RSV-012 상한, RSV-023 질문, RFR-018 UAS early, B2B-005, B2B-010, B2B-012(491, 재개), B2B-016, VBG-002 상한, VBG-004, MCT-006·MCT-008·FRK-007 기본값.
- **코드를 읽고 직접 시험한 호 흐름:**
  - CANCEL과 B의 200이 엇갈리는 글레어: ACK 뒤 BYE, A에는 487, 미디어 시작 0, 레그 표 0. 통과.
  - 1xx 전에 CANCEL: 1xx를 받은 뒤 CANCEL. 통과.
  - 드레인 상태별 처리(503+Retry-After, shutdown 예고, REFER+Replaces, Reason 헤더): 시험 있음, 통과.
  - mctl 하트비트: 기본 1초/3초이고, 판정은 1초 간격으로 해서 실제로는 3~4초. 이어서 풀 Grace 2초 뒤 `released`, 그 뒤 BYE. 미디어 쪽은 시그널링을 잃으면 3초 뒤 포트를 반납한다.
  - 임대 갱신: 벨이 울리는 동안 10초마다 alloc을 다시 보낸다. B 레그와 봇 bridge 전환에도 적용된다.

## 불안정 시험 점검

- `go test -race -count=3 ./...`: 22개 패키지 전부 통과.
- `-race -count=10 -cpu 1,4`로 핵심 9개 패키지를 다른 시험 프로세스와 동시에 돌렸을 때: mediasrv와 media가 실패했다(F7의 데이터 경쟁, F8의 시간과 포트 문제). 같은 조합을 단독으로 `-count=4 -cpu 4`나 `-cpu 1`로 돌리면 모두 통과한다.
- `TestShutdownAndFarewell` 단독 `-count=30`: 1회 패닉(F8a).

## 잘 된 점

- B2BUA 상태 기계가 `ended` 가드를 일관되게 쓴다. 글레어(CANCEL과 200), 늦은 alloc이나 start 콜백, 끝난 뒤 온 B의 응답을 모두 안전하게 정리하고, 재현 시험 두 개가 그대로 통과했다.
- proxy와 포킹 시험이 강하다. 8개 변이(503→500, 408 금지, 6xx 우선과 CANCEL, 인증 합치기, Timer C 재시작, 482)를 모두 잡았다.
- REFER와 Replaces 처리(id 대조, terminated, 60초 상한, 400·486·603), WebSocket 핸드셰이크와 프레이밍(Accept 값, 하위 프로토콜, 마스크 키, UTF-8, 서버 마스크), 중계(SSRC, 타임스탬프 틈, DTMF PT, hold)는 시험이 합격 기준을 실제로 증명한다.
- 미디어 프로세스 손실과 재연결(sync, 세대)은 실제 mediasrv 두 대로 시험하고, 짧은 끊김에는 호를 유지하고 죽으면 정리하는 것까지 확인한다.
- 드레인이 응답 전, 봇, 상담사 호를 나눠 처리하고, BYE의 Reason, 종료 안내, 상담사 상한까지 D-36과 맞게 구현되어 있다.
