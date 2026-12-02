# M4 스프린트 계획 (2주 단위, 2026-12-02 ~ 2027-02-19)

작성 2026-12-01. `m4-plan.md`(범위, 결정 D-16~D-26, 구조 변경, 게이트 기준)의 실행 계획이다. 주 단위 표를 2주 스프린트 다섯 개, 짧은 스프린트 하나, 게이트 사흘로 다시 짰다.

같은 날 미디어를 별도 프로세스로 두기로 해서(D-24) 약 3.5일이 늘었다. S3에 미디어 프로세스를 넣고, 밀려난 항목을 S4~S6으로 옮겼다. 그래서 최종 게이트가 02/12에서 **02/19**로 한 주 늦어졌다.

## 1. 스프린트 한눈에

| 스프린트 | 기간 | 작업일 | 목표 | 끝에 |
| --- | --- | --- | --- | --- |
| S1 | 12/02(수) ~ 12/15(화) | 10 | 요구사항 확정, `ua` 구조 정리, 발신번호(PAI), CI 가동 | 스프린트 리뷰 |
| S2 | 12/16(수) ~ 12/29(화) | 9 (12/25 휴일) | DNS resolver(RFC 3263), REFER 블라인드 전환 | **M4-A 게이트 (12/29)** |
| S3 | 12/30(수) ~ 01/12(화) | 9 (1/1 휴일) | B2BUA, **미디어 프로세스 분리(`cmd/vbgw-media`, 제어 프로토콜 `mctl`)**, 미디어 앵커링 | 스프린트 리뷰 |
| S4 | 01/13(수) ~ 01/26(화) | 10 | Replaces와 샤드 간 조회, VBG 공통 세션·WebSocket·gRPC(미디어 프로세스 안), `cmd/vbgw` | **M4-B 게이트 (01/26)** |
| S5 | 01/27(수) ~ 02/09(화) | 10 | stateful proxy와 포킹, 소크 도구와 24시간 소크, HA 1단계 | 스프린트 리뷰 |
| S6 | 02/10(수) ~ 02/16(화) | 5 | 녹취 탭, stateless proxy, 밀린 항목, 랩 종합 시험 | 스프린트 리뷰 |
| 게이트 | 02/17(수) ~ 02/19(금) | 3 | 에이전트 검수 5종, 결함 수정, 승인 | **M4 게이트 (02/19)** |

스프린트는 수요일에 시작해 다음 주 화요일에 끝난다.

| 언제 | 무엇 | 누가 |
| --- | --- | --- |
| 첫날(수) | 계획: 백로그 확정, 결정이 필요한 것 제시 | Claude가 안을 내고 사용자가 확정 |
| 매일 | 작업 목록(작업 위젯) 갱신, 막힌 것만 알림 | Claude |
| 둘째 주 목요일 | 랩 시험 요청: 시험 절차와 명령을 미리 보냄 | Claude → 사용자 |
| 마지막 날(화) | 리뷰: 완료 기준 대조, 데모(랩 증빙), 다음 스프린트로 넘길 것 | 함께 |
| 리뷰 직후 | 회고: 잘된 것과 바꿀 것 한두 개를 `m4-sprints.md` 9장에 기록 | 함께 |

모든 스프린트의 **완료 정의(DoD)** 는 같다.

1. `go vet`, gofmt, golangci-lint가 0건이다.
2. `go test ./... -race`가 통과하고, 새 요구사항이 모두 `reqcheck`에 연결되어 있다.
3. 새 코드에는 `// req:` 태그가 붙은 테스트가 있고, 핵심 분기는 변이 검사로 테스트가 실제로 잡아내는지 확인했다.
4. 새 파서·코덱에는 퍼저가 있고 CI 야간 작업에 등록되어 있다.
5. 랩 회귀를 1회 돌렸다(직접 연결 모드, `summary.txt`가 모두 PASS).
6. 문서(요구사항, 결정, README 상태)를 갱신하고, 커밋과 사용자 컴퓨터·Project 동기화를 마쳤다.

공수는 Claude의 작업일 기준 추정이다. 항목 ID는 `S<스프린트>-<번호>`다.

## 2. S1 (12/02 ~ 12/15): 기반 정리

목표: M4 요구사항을 확정하고, B2BUA·proxy가 올라설 `ua` 구조를 정리한다. 발신번호 기능을 끝내고 CI를 실제로 돌린다.

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S1-01 | M4 요구사항 세분화 | RSV 확정(6.1절 초안), RFR, PAI, B2B, ANC, XSH, VBG, MCT, PRX, FRK, SOK, HAA를 ID·근거·검수·합격 기준으로 작성. `reqcheck` 접두어 추가는 해당 스프린트에서 켠다 | `docs/requirements/m4.md` | 약 170건 | 2 | 사용자 승인 |
| S1-02 | `callbot-requirements.md` 통합 | ID 충돌 정리(`CB-` 접두어 또는 흡수), RFC와 다른 항목 정정(PRK-005, SST-005, DTM fmtp), SDP-002는 받아들이는 쪽으로 | `docs/` | — | 0.5 | 충돌 표 0건 |
| S1-03 | VBG v0 규격 초안 | 세션 모델(호 시작·오디오·DTMF·재생 중단·전환 요청·종료), WebSocket 메시지(JSON 제어, 바이너리 PCM), gRPC `.proto`(양방향 스트림, oneof), 오디오 8 kHz 16비트 LE 20 ms = 320바이트, 오류·종료 코드, 역압 규칙, 토큰 인증 | `docs/vbgw-protocol.md`, `vbg/vbgw.proto` | VBG | 1 | 사용자 검토 |
| S1-04 | GitHub 원격과 CI | 원격 연결(사용자가 GitHub 연결), push, CI 첫 실행과 실패 수정, 야간 퍼징 확인 | `.github/workflows/ci.yml` | — | 0.5 | CI 녹색 |
| S1-05 | `Dialog` 상태 분리 | 37개 필드를 공통(ID, 경로 집합, 원격 대상, CSeq, 세션 타이머)·UAS 전용·UAC 전용으로 나눔. 외부 API는 유지 | `ua/dialog.go`, `ua/uas.go`, `ua/uac.go` | 기존 | 1.5 | 기존 452건 통과, 동작 변화 0 |
| S1-06 | 대화 중 요청 공통 계층 | re-INVITE(in/out), UPDATE(in/out), 세션 타이머(UAS/UAC)의 중복을 한 `dialog usage` 계층으로. 들어오는 요청 분기, 나가는 요청 생성(Route, CSeq, Contact), 491 글레어 처리를 공유 | `ua/usage*.go` (신규), 기존 파일 축소 | 기존 | 2.5 | 기존 시험 통과, 중복 함수 목록 0, 랩 회귀 1회 |
| S1-07 | `uac.go` 분할 | 발신, 응답 처리(`onInviteResponse` 복잡도 33 → 15 이하), 취소, 종료, 타이머로 파일·함수 분리 | `ua/uac_*.go` | 기존 | 1 | gocyclo 15 이하 |
| S1-08 | 발신번호 PAI·Privacy | `Call.CallerID()`(PAI → From 순, `TrustedPeers` 밖이면 PAI 무시), `Privacy: id`이면 표시 금지 표식, 발신 옵션 `PAI`·`Privacy`, 신뢰 경계 밖으로 나가는 요청에서 PAI 제거, 로그 마스킹 | `ua/identity.go` (신규) | PAI 약 6 | 1 | 단위 시험, 랩: 소프트폰 번호가 PAI로 보임 |
| S1-10 | 미디어 프로세스 설계 (D-24) | 시그널링·미디어 프로세스 경계, `mctl` v0 규격(명령·이벤트·오류, 하트비트, 버전 협상), 장애 처리(어느 쪽이 죽어도 호와 포트 정리), 시그널링 1 : 미디어 N, 봇 엔진이 미디어 프로세스에 붙는 경로, 지연 예산 | `docs/media-process.md`, `docs/mctl-protocol.md` | MCT | 0.5 | 사용자 검토 |
| S1-09 | RFC 점검 D3·D4 | 모든 메서드(ACK, CANCEL 제외)의 Require 검사, OPTIONS 응답에 Accept | `ua/server.go` | UAS 개정 | 0.5 | 시험 |
| 사용자 | SBC 랩 첫 실행 | `LAB_SBC=1 ./up.sh`, 7000 발신, `./down.sh` | 랩 | — | — | `summary.txt` 공유, 막히면 출력 공유 |
| 사용자 | 결정 (회신 완료 2026-12-01) | 시험 도구는 외부 라이브러리 허용(D-22), VBG는 토큰만·TLS는 M5(D-23), 미디어 별도 프로세스(D-24), `callbot-requirements` 통합(D-25), 소크 장소는 S5에(D-26) | — | — | — | — |

공수 합계 약 11일. 넘치면 S1-07(`uac.go` 분할)을 S2 초로 미룬다.

### S1 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | S1-01 | `requirements/m4.md` 189건(RSV 24, RFR 22, PAI 7, B2B 20, ANC 14, XSH 4, MCT 15, VBG 27, PRX 25, FRK 12, SOK 8, HAA 8, 이월 3). **승인(D-30)** |
| 12/02 | S1-02 | `callbot-requirements.md` ID를 `CB-`로 바꾸고 16장에 대응·정정 표. SDP 순서 위반은 기본 수락(SDP-019, `Limits.StrictOrder`), SDP-004 개정 |
| 12/02 | S1-03 | `vbgw-protocol.md`, `vbg/vbgw.proto` v0. **게이트웨이가 클라이언트, 봇 엔진이 서버**(D-27), 봇 연결 뒤 200(D-28). **승인(D-30)** |
| 12/02 | S1-10 | `media-process.md`, `mctl-protocol.md` v0, 하트비트 3초(D-29). **승인(D-30)** |
| 12/02 | S1-08 | `ua/identity.go`: `Call.CallerID()`, PAI·Privacy 읽기, 발신 `InviteOpts.Identity`, `UACConfig.TrustedPeers`, `StripPAI`, 번호가 로그에 남지 않는 `LogValue`. 랩 `send_pai=yes`, echobot 통계 `caller_pai`. reqcheck에 PAI 추가(PAI-007은 랩 증빙 대기) |
| 12/02 | S1-09 | Require 검사를 ACK·CANCEL 외 모든 메서드로(UAS-020), OPTIONS에 Accept류(UAS-021) |
| 12/02 | S1-05 | `Dialog`를 공통 + `uasSide`, `uacSide`, `usageState`로 나눔(임베딩이라 필드 이름 그대로) |
| 12/02 | S1-06 | `ua/usage.go`, `usage_reinvite.go`: 우리 UPDATE·re-INVITE 송신(491 재시도, 401/407 재인증, 2xx ACK, 실패 처리)과 세션 타이머 갱신·만료를 한 벌로. `dialogOwner`로 역할 차이만 받는다. 받는 호 쪽에도 `Server.Reinvite`가 생겼고(B2B-012 준비), 거기 온 늦은 2xx는 stray 경로에서 ACK한다. UAS 쪽 UPDATE도 491 재시도를 하고, 앱 UPDATE가 열린 동안 갱신 시점이 와도 BYE하지 않는다(결함 수정). UAC의 branch 표(`reinvs`, `upds`)는 없어졌다 |
| 12/02 | S1-07 | `uac.go`(899줄)를 `uac.go`, `uac_response.go`, `uac_end.go`로 나누고 `onInviteResponse` 복잡도 33 → 15 이하 |
| 12/01 | 사용자 | GitHub 비공개 저장소 생성과 push 완료(커밋 19bdfae). Claude 쪽 GitHub 연결은 아직(저장소 접근 권한 없음), CI 결과 미확인 |
| 12/01 | 랩 회귀 | 직접 연결(20261201-160039): 자동 판정 22개 모두 PASS. 에코 98 %, DTMF 27개 되돌림, hold 3회, 손실 0 %, **PAI-007 증빙(PAI 1호)**. 우리 쪽 UPDATE 갱신은 관측 안 됨: 장비의 hold re-INVITE가 37초 이하 간격으로 와서 갱신 시점(60초)이 오지 않았다. S1-06이 고친 경로라 hold 없이 70초 통화 한 번이 더 필요 |
| 12/01 | SBC 랩 | 첫 실행(20261201-160558, Kamailio 5.6.3, rtpengine 10.5): 22개 중 21 PASS, 1 CHECK(시작 톤 34/40 프레임). Record-Route(`lr`) 경유 대화 중 요청, rtpengine 미디어, SBC가 넘긴 PAI 확인. 톤 CHECK는 echobot 시험 도구 쪽 문제로 본다(톤을 받은 프레임 수에 맞춰 내보내서, 통화 시작 때 수신이 몰리면 송신 큐 16프레임을 넘는다). 원인 확인용으로 통계에 `tx_dropped`를 더했다 |
| 12/01 | 랩 재확인 | 직접 연결 두 번(20261201-162901, -163144, 커밋 9411fe2). **우리 UPDATE 갱신 확인**: hold 없는 통화에서 응답 후 60.0초, hold가 있던 통화에서는 마지막 장비 갱신 뒤 60.0초에 UPDATE를 보내고 200을 받았다(S1-06 경로). PAI 1호 두 번 모두. 에코 CHECK 2건은 시험 중 말을 거의 하지 않아서다(무음 아닌 프레임 33개, 13개). `tx_dropped` 796은 hold 16.4초 동안 우리가 recvonly라 보내지 않는데 echobot이 받은 프레임을 계속 큐에 넣은 것(약 820프레임)이다. 결함은 아니지만 **S3 VBG 설계 메모: hold 중에는 봇 재생 큐를 멈추고 읽기를 멈추거나(흐름 제어) 버릴지 정한다.** SBC 톤 CHECK는 재확인하지 않았다(선택) |

## 3. S2 (12/16 ~ 12/29): DNS와 블라인드 전환 → M4-A 게이트

목표: 이름으로 된 트렁크에 붙고, 봇이 상담사에게 넘긴다.

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S2-01 | 목적지를 URI로 | `Stack.SendURI`(목적지 URI, 경로 집합)와 결과 콜백. 기존 `Send(AddrPort)`는 숫자 IP 빠른 길로 유지. `Dialog.NextHop` 이름 처리(D-15 한계 해소) | `transaction/stack.go`, `ua/dialog.go` | RSV-001, 018 | 1.5 | 숫자 IP는 DNS 호출 0건, 이름은 resolver 경유 |
| S2-02 | DNS 코덱 | 질의 작성(ID 무작위), 응답 파싱(이름 압축, A, AAAA, SRV, NAPTR, CNAME, SOA 최소), TC 비트 시 TCP 재질의, 원본 주소·ID 확인, 크기 상한 | `resolve/dns*.go` (신규) | RSV-013 | 2 | 단위 시험, 퍼저 `FuzzDNSMessage` 30분 |
| S2-03 | RFC 3263 해석 | 전송 선택(transport 매개변수, SIP/SIPS 기본), NAPTR 필터·정렬, SRV 우선순위·가중 무작위, `.` 대상, A/AAAA(IPv4 먼저, D-12), 기본 포트 | `resolve/rfc3263.go` | RSV-002~009 | 1.5 | 표 기반 시험 |
| S2-04 | 캐시와 일꾼 | TTL 캐시, 음성 캐시(RFC 2308), 실패 서버 일시 제외와 재시도, 샤드 밖 일꾼 풀, 결과를 `Stack.Post`로 반환, 상한(요청당 질의, 대상 수, 시간, 일꾼, 초당 조회), 응답 경로와 캐시 공유(기존 `transport/resolve.go` 이전) | `resolve/cache.go`, `resolve/worker.go` | RSV-012, 014, 015, 020, 021 | 1.5 | 가상 시계 시험, 느린 DNS에서 샤드가 막히지 않음 |
| S2-05 | 장애 시 다음 서버 | 503·전송 실패·Timer B/F를 실패로 보고 새 branch로 다음 대상, 한 트랜잭션의 재전송·ACK·CANCEL은 같은 서버, 큰 요청의 TCP 전환, SIPS 다운그레이드 경고 | `transaction`, `ua` | RSV-010, 011, 016, 019 | 1 | 실패 주입 시험 |
| S2-06 | REFER 블라인드 전환 | 대화 중 REFER 송신(Refer-To, Referred-By, `Supported: norefersub`), 202/거절 처리, `Event: refer` NOTIFY의 sipfrag(1xx/2xx/4xx~6xx) 해석과 200 응답, 암묵 구독 종료(`Subscription-State: terminated`), 결과에 따른 BYE 또는 호 유지와 앱 통지, 받은 REFER는 기본 403(정책 훅). `bot`에 `Transfer(target)` | `ua/refer.go` (신규), `bot`, `cmd/echobot`(DTMF `*9`로 전환) | RFR 약 15 | 2 | 단위 시험, 랩 시험 3종 |
| S2-07 | 랩 확장 | DNS 컨테이너(dnsmasq, SRV·NAPTR, A 레코드 두 개로 장애 넘김), Asterisk 내선 1002(상담사)와 소프트폰 두 번째 계정, `extensions.conf`의 REFER 허용 | `test/field/lab/` | RSV-022 | 0.5 | `up.sh` 모드 추가 |
| 사용자 | 랩 시험 | FQDN 트렁크 호, DNS 대상 하나를 죽였을 때 넘김, 전환 성공·상담사 거절·무응답 | 랩 | — | — | 증빙 3~4건 |
| 게이트 | **M4-A (12/29)** | 구조 정리, RSV, PAI, REFER가 완료 기준을 채웠는지 점검. 밀린 것은 S3로 넘기고 S3 범위를 조정 | `docs/m4-gate-a.md` | — | 0.5 | 리뷰어 승인 |

공수 합계 약 10.5일(작업일 9일). REFER(S2-06)가 넘치면 랩 시험만 S3 첫날로 넘긴다.

### S2 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | S2-02 | `resolve/dns.go`, `client.go`: DNS 코덱(A, AAAA, CNAME, SRV, NAPTR, SOA, 이름 압축은 뒤로만, 포인터·이름·라벨·레코드 수 상한), 클라이언트(질의 ID crypto/rand, 연결형 UDP로 출처 확인, ID·질문 대조, TC면 TCP, 서버 장애 시 다음 서버). `FuzzDNSMessage` 30초 패닉 0, CI 야간 퍼징에 추가 |
| 12/02 | S2-03, S2-04 | `resolve/resolver.go`: RFC 3263 §4(maddr, transport 매개변수, 숫자 IP 바로, 이름+포트는 A만, NAPTR 필터·정렬, SRV 우선순위·가중, `.`, A 다음 AAAA), TTL 캐시와 음성 캐시(SOA 최소값, 상한 300초), 실패 대상 30초 뒤로, CNAME 8단계, SIPS 다운그레이드 감지, 결정적 순서(stateless proxy용), 일꾼 수·초당 조회·질의 수·시간 상한. `LookupSRV`/`LookupNetIP`로 응답 경로(`transport.DestResolver`)도 같은 캐시를 쓸 수 있다. SRV 가중 선택은 RFC 2782 절차의 편향(가중치 0 쪽으로 한 칸) 대신 가중치에 정확히 비례하게 했다 |
| 12/02 | S2-01, S2-05 | `ua/uac_locate.go`: `InviteOpts.NextHop`이 없으면 `UACConfig.Locator`로 Request-URI를 샤드 밖에서 풀고 `Stack.Post`로 돌아온다. 스택 전송과 다른 전송의 대상은 건너뛴다. 대화 전 503·Timer B·전송 오류면 같은 CSeq, 새 branch로 다음 대상, 실패 대상은 `MarkFailed`. 대화 중 요청은 응답한 서버로 간다. **남은 것: RSV-019(큰 요청 TCP 전환)는 스택이 전송 하나만 쓰는 구조라 TCP 요청 경로와 함께 S5로 미룬다. echobot·랩 연결(RSV-022)은 S2-07** |
| 12/02 | S2-06 | `ua/refer.go`: 우리 REFER(Refer-To, Referred-By, `Supported: norefersub`, 선택 `Refer-Sub: false`), 202·거절·시간 초과, 암묵 구독 NOTIFY(`Event: refer;id=`, sipfrag 상태 줄, 틀린 본문은 200 후 무시, `terminated`), 성공이면 BYE(`KeepCall`로 끔), 60초 결과 대기, 동시 전환 하나, 대화가 끝나면 정리. 받은 REFER는 `ReferHandler`(없으면 403), Refer-To 검사(400, 403), 대화 밖 403, 수락하면 202와 NOTIFY 100, `Notify(code)`로 결과 보고. echobot은 `*9`로 `-transfer` 대상에 REFER. 랩: 내선 1002(상담사), 요약에 REFER 판정 줄 |
| 12/01 | 랩 REFER | 20261201-173240(성공 1건), -173908(5건). **성공 4건**: REFER → 202 → NOTIFY 100·180·200 → 우리 BYE, 1001과 1002 연결. **실패 2건**(1002 미등록 때): NOTIFY 100·503, 우리 BYE 없음(호 유지), 60초 뒤 장비가 BYE. 거절·무응답 시험은 Asterisk가 넘긴 즉시 200을 알려 성공과 구분되지 않았다(장비 동작, `field-test-m3.md` 10장). 상담사 실패를 봇이 알아야 하는 시나리오는 B2BUA(S3)로 간다. 요약기는 호마다 REFER 줄을 내도록 고쳤다. RFR-022는 주의 깊은 전환(S4) 뒤 닫는다 |
| 12/02 | S2-07 | echobot `-call URI -dns 서버`: 우리 resolver 로 이름을 찾아 건다(다음 서버 넘김 포함), 통계에 `out_*`, `dns_queries`. 스모크 `test/smoke/echobot_dns.py`(가짜 DNS, 503 서버 → 다음 서버, 같은 CSeq, ACK) 통과, CI 에 추가. 이 작업 중 `-log off`에서 echobot 의 전환·발신 로그가 nil 로거로 패닉하던 결함을 찾아 고쳤다. 랩 DNS 모드(`LAB_DNS=1`, dnsmasq: NAPTR → SRV 두 대상, 첫 대상은 죽은 주소), 요약기에 발신 호 판정. 랩 실행 대기 |
| 12/01 | 랩 DNS | 20261201-175328(DNS 모드): **RSV-022 증빙.** echobot이 `sip:1001@pbx.lab`을 우리 DNS 클라이언트로 찾고(질의 6), 첫 SRV 대상(죽은 주소)을 포기한 뒤 Asterisk로 넘겨(1회) 호가 성립했다. 에코 98 %, DTMF 10개, 손실 0 %. 같은 통화에서 `*9`로 우리가 건 호(UAC 대화)의 REFER 전환도 성공(100·180·200 → 우리 BYE). Session-Expires 없음 CHECK는 echobot이 발신 때 타이머를 요청하지 않아서, 발신번호 CHECK는 받은 호가 없어서다(요약기 고침) |


## 4. S3 (12/30 ~ 01/12): B2BUA와 미디어 프로세스

목표: 미디어를 별도 프로세스로 떼고(D-24), 봇이 호 경로에 남은 채 상담사 레그를 붙인다. 두 레그 사이 미디어는 미디어 프로세스 안에서 중계한다.

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S3-01 | B2BUA 레그 모델 | A·B 레그 쌍, 상태(시도, 벨, 연결, 종료), B 레그 Call-ID를 A와 같은 샤드에 떨어지게 생성(샤드 해시 역산), 레그 표와 정리 | `b2b/` (신규) | B2B 약 8 | 1.5 | 샤드 동일성 시험(10만 개 생성) |
| S3-02 | B2BUA 시그널링 | 응답 전달(1xx, 2xx, 오류 매핑), CANCEL 전파, 한쪽 BYE → 다른 쪽 BYE, re-INVITE·UPDATE 전달(hold 포함), Session Timer는 레그별 독립, 헤더 정책(넘길 것: PAI 정책 적용, Diversion/History-Info는 기본 넘김, 버릴 것: Via, Route, Record-Route, Contact, 토폴로지) | `b2b/` | B2B 약 12 | 2.5 | 단위 시험 |
| S3-03 | `mctl` 제어 프로토콜 | v0 규격 구현: 길이 접두 JSON 프레임, 요청·응답 상관 ID, 명령(포트 할당, 협상 결과 적용, 시작, 브리지, 녹취, 재생·DTMF, 해제), 이벤트(DTMF, 수신 무음, 봇 요청, 통계), 하트비트, 버전 협상, 크기 상한. 클라이언트(시그널링 쪽)와 서버(미디어 쪽) | `mctl/` (신규) | MCT 약 8 | 1.5 | 단위 시험, 퍼저 `FuzzMCTLFrame` |
| S3-04 | 미디어 프로세스 | `cmd/vbgw-media`: `media.Session` 묶음 관리, 포트 풀, 제어 채널 끊김 시 정해진 시간 안에 정리, 지표·관리 포트, 드레인. 시그널링 쪽 어댑터(`mctl` 클라이언트가 기존 `bot.Params`를 원격으로 적용) | `cmd/vbgw-media/` (신규), `mctl/client.go` | MCT 약 6 | 2 | 프로세스 두 개로 echobot과 같은 통화(톤·에코·DTMF) 스모크, 한쪽 강제 종료 시 정리 시험 |
| S3-05 | 미디어 앵커링 | 미디어 프로세스 안에서 두 세션 사이 RTP 중계(코덱이 같으면 디코딩 없이), DTMF(4733) 중계, SSRC·순서 번호 다시 쓰기, latching(M3 이월), hold 시 방향 반영, 중계 지연·손실 지표, 벤치마크 | `media/relay.go` (신규) | ANC 약 10 | 2 | 단위 시험, 벤치마크(패킷당 할당 0) |
| 사용자 | 랩 시험 | 시그널링·미디어 두 프로세스 구성으로 기본 통화, B2BUA 모드로 상담사 1002 브리지 | 랩 | — | — | 증빙 |

공수 합계 약 9.5일(작업일 9일). WebSocket과 VBG 공통 세션은 S4로, 녹취 탭은 S6으로 옮겼다.

### S3 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | 결정 | D-31(RSV-019는 S5), D-32(M4-A 승인, CI 확인은 열린 항목) |
| 12/02 | S3-03 | `mctl/`: 프레임(4바이트 길이 + JSON, 64 KiB 상한, 틀리면 끊음), hello(주 버전 확인, 토큰 상수 시간 비교, 미디어 쪽 주소·포트·호 수), 명령(요청 ID로 응답 짝짓기, 기본 500 ms 시간 초과, 늦은 응답은 버리고 셈, 명령마다 고루틴이라 느린 `start`가 핑을 막지 않음, 샤드용 `DoAsync`), 이벤트(연결마다 일련번호), 하트비트(1초 핑, 3초 무응답이면 끊음). `FuzzMctlFrame` 15초 패닉 0, CI 야간 퍼징에 추가 |
| 12/02 | S3-01 | `b2b/legs.go`: A·B 레그 쌍과 레그 표(Call-ID로 상수 시간 조회, 직렬 대상용 B 교체, 상한), 상태는 앞으로만 가고 상태마다 한 번 알림, `CallIDFor`(128비트 무작위, A의 Call-ID를 담지 않고 같은 샤드에 떨어지게, 10만 개 시험) |
| 12/02 | S3-05 | `media/relay.go`: 두 세션 브리지. 같은 G.711이면 디코딩 없이, 다르면 PCMU↔PCMA 표, 내보내는 쪽 SSRC·순서 번호로 다시 쓰고 원본 타임스탬프 간격(손실)은 그대로, 원본 SSRC가 바뀌어도 이어짐, DTMF는 상대 레그의 PT로(없으면 버림), hold면 보내지 않음, 브리지 중에는 자기 오디오를 내지 않음, 주소 필터·latching·수신 무음은 레그마다 그대로. 패킷당 할당 0 확인. 녹취 탭은 S6 |
| 12/02 | S3-04 | `mediasrv/`(미디어 프로세스 본체)와 `cmd/vbgw-media`: mctl 명령 alloc(같은 호 ID면 같은 포트), start(두 번째는 무시, echo·bridge_only), send, update, dtmf, bridge·unbridge, release(없는 호도 ok), sync, drain, stats. 32초 임대 만료 반납과 `released` 이벤트, DTMF·수신 무음 이벤트, 옛 세대 명령 거부, 시그널링이 끊기면 3초 기다렸다 정리(그 안에 다시 붙어 sync하면 유지). 루프백 밖에서 듣으면 토큰 필수. 시험 5개(에코 통화, 브리지, 임대, 세대·sync·드레인, 끊김 정리) |
| 12/02 | S3-02 | `b2b/b2b.go`: 받은 호(A)마다 미디어 할당 → B 레그 INVITE(같은 샤드 Call-ID, 허용 헤더만: PAI·Privacy·Diversion·History-Info·User-to-User, A의 Via·Route·Contact·Call-ID는 넘기지 않음, 우리 미디어 주소로 다시 쓴 offer) → B 180이면 A에 180 한 번 → B 2xx면 B 미디어 시작, A에 200, 두 레그 브리지 → A의 ACK 뒤 A 쪽 송신. B 실패 코드는 A에 그대로(응답 없음은 408), A CANCEL은 B CANCEL, 한쪽 BYE·세션 타이머·수신 무음은 다른 쪽 BYE, 레그마다 세션 타이머는 각자. hold·재개 re-INVITE는 방향을 그대로 반대 레그에 보내고 그 답으로 원래 요청에 답한다(491도 그대로). `-agent`가 없으면 미디어 프로세스의 에코 모드로 받는다(S4 봇 엔진 전까지의 자리). `ua.InviteOpts.CallID` 추가 |
| 12/02 | S3-04 연결부 | `b2b/media.go`: `Media` 인터페이스와 mctl 어댑터(`MctlMedia`: 호 ID↔SIP Call-ID, 이벤트를 그 호의 샤드로), `MidSource`. `cmd/vbgw`: 시그널링 실행 파일(미디어 프로세스에 먼저 연결, 끊기면 종료) |
| 12/02 | 두 프로세스 스모크 | `test/smoke/vbgw_two_process.py`, CI 추가: ① 에코(200의 미디어 포트가 미디어 프로세스 범위, RTP 되돌림, BYE) ② B2BUA(상담사가 새 Call-ID·우리 Via로 받음, 180·200·ACK, 고객 RTP가 상담사에게 중계, hold sendonly가 상담사로·recvonly가 고객으로, 고객 BYE가 상담사 레그 BYE로) 통과 |
| 12/01 | CI | GitHub 연결(Claude가 `nayupuel/sipstack`에 직접 push, 사용자 결정). 지난 실행 기록: S1까지 녹색, S2-06·S2-07은 `test/depcheck/depcheck_test.go` gofmt 위반으로, S3-01은 DNS 스모크와 SIGTERM 스모크의 UDP 포트 충돌로 실패. 둘 다 이미 고친 상태였다. 커버리지 하한(80 %)은 실행 파일(cmd/)이 늘면서 전체 79.1 %로 내려가 라이브러리 패키지만 재도록 바꿨다(87.3 %, 실행 파일은 스모크가 맡는다). 앞으로 커밋 전 `gofmt -l .`을 저장소 전체에 돌린다 |
| 12/02 | S3 마무리 | **B2B 단위 시험** `b2b/b2b_test.go`: 루프백 실제 스택 + 가짜 미디어 + 원시 소켓 발신자·상담사로 브리지 성공(헤더 정책, 1xx 한 번, SDP 주소 다시 쓰기, 브리지), 상담사 486 전달, 상담사 BYE → 발신자 BYE, CANCEL 전파와 487, hold 방향 전달, 수신 무음 → 양쪽 BYE, 에코 모드, 미디어 할당 실패 503, offer 없는 INVITE 488. b2b 커버리지 0 → 69.8 %. **reqcheck**: ID 정규식이 숫자 든 접두어(B2B)를 읽지 못하던 것을 고치고 CI에 B2B·MCT·ANC 추가(남은 것 skip: B2B-013/014/015/018/019/020, MCT-011/012/014/015, ANC-008/011~014). mediasrv 태그 정정(MCT-011→MCT-004, MCT-012·015 제거), `TestProcessSplit`(MCT-001: vbgw는 media를, vbgw-media는 ua를 간접으로도 링크하지 않음). **랩**: `LAB_VBGW=1 ./up.sh`(`docker-compose.vbgw.yml`, `lab-vbgw.env`, vbgw .20 + vbgw-media .21, 토큰 mctl, 상담사 1002), `analyze_vbgw.py`(A·B 레그 짝짓기, 레그별 판정과 RTP 중계율, 남은 호), `finish-vbgw.sh`, vbgw·vbgw-media `-stats`. 루프백 모의 랩(별칭 주소 세 개, 원시 소켓 캡처)으로 4호 37개 판정 PASS 확인. 절차는 `field-test-m3.md` 12장 |
| 12/02 | 랩 VBGW 1차 | 20261202-093323: 호 3건 모두 B2BUA 경로(B 레그 3, 1002 울림 3). 2건은 1002 거절 → B 403 → A 403(Asterisk가 거절을 403으로 냄), 1건은 1001 취소 → B CANCEL, 487. 연결된 호 없음(시험 1·2·5 미실시). 남은 호 0. **발견**: 1002 화면에 발신자가 `vbgw`로 보였다(B 레그 From이 `sip:vbgw@`이고 Asterisk가 트렁크 PAI를 믿지 않음). `cmd/vbgw` `-from-caller`(기본 켬: B 레그 From 사용자 = 고객 번호, 비공개면 anonymous), 랩 트렁크 `trust_id_inbound=yes` |
| 12/02 | 랩 VBGW 2차 | 20261202-095900: 한 앱에 1001·1002를 등록하면 1002가 받는 순간 앱이 호를 거절했다(B 403, 호 3건 모두). 시험 구성 한계. Asterisk 자동 상담사 7090(에코)·7091(상담사가 끊음)·7092(통화 중)·7093(무응답)과 `lab-trunk` 문맥(트렁크 호가 709X로 되돌아가는 고리 차단), vbgw `-agent`의 `{user}`(누른 번호로 상담사 선택) 추가. `field-test-m3.md` 12.1 |
| 12/02 | 랩 VBGW 3차 | 20261202-100943: 7090 네 번 모두 vbgw가 바로 503(B 레그 없음). 원인은 `lab-vbgw.env`의 기본값 `${LAB_VBGW_AGENT-sip:{user}@…}`를 bash가 첫 `}`에서 끊어 상담사 URI가 `sip:{user@…}`가 된 것(Claude 실수). 기본값을 변수로 분리, vbgw는 시작 때 `-agent` URI를 검사해 틀리면 종료 |
| 12/02 | 랩 VBGW 4차 | 20261202-101859(자동 상담사): **38개 판정 모두 PASS.** 7090·7091 브리지 연결(중계율 양방향 100 %, 1371·301 패킷), 7092 486 전달, 7093 CANCEL 전파. **발견(결함)**: 7093을 34.6초 울리는 동안 미디어 임대(32초)가 끝나 미디어 프로세스가 진행 중인 호의 포트 두 개를 반납했다(`lease_expired=2`). 늦게 받는 상담사면 음성 경로가 없었을 것. 수정: 시작 전 `alloc`을 다시 보내면 임대 연장(`renewed` 지표), B2BUA가 A 응답 전까지 10초마다 갱신, `released` 이벤트를 받으면 응답 전은 B CANCEL·A 503, 응답 뒤는 양쪽 BYE. 요약기는 임대 만료를 FAIL로 낸다. 7090에서 먼저 끊은 쪽이 상담사였다(`#`으로 에코가 끝난 것으로 보임): 고객이 먼저 끊는 연결 호는 한 번 더 |
| 다음 | S3 랩 | 사용자 랩: 12장 1~6번. 결과로 B2B-020, ANC-014(DTMF·양방향), MCT-015 일부를 닫는다. 직렬 대상(다음 상담사)과 고아 정리(B2B-018)는 S4 정책 API와 함께 |


## 5. S4 (01/13 ~ 01/26): 주의 깊은 전환, 봇 엔진 연동 → M4-B 게이트

목표: 주의 깊은 전환을 끝내고, 봇 엔진이 미디어 프로세스에 WebSocket과 gRPC로 붙는다. VBGW 두 프로세스가 랩에서 돈다.

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S4-01 | 샤드 간 조회 | 대상 Call-ID의 샤드로 조회 이벤트 보내기, 결과 이벤트 받기, 시간 제한, 대상 없음 481. 다른 샤드 상태 직접 접근 금지(race 시험으로 확인) | `transaction`, `ua` | XSH 약 4 | 1 | race 시험 |
| S4-02 | Replaces | 받은 INVITE의 Replaces 해석(call-id, to-tag, from-tag, early-only), 대상 대화 교체와 원래 대화 BYE, REFER의 Refer-To에 Replaces 싣기(주의 깊은 전환 송신), REFER·B2BUA 두 방식 모두 | `ua/replaces.go` (신규), `b2b` | RFR 약 6 | 1.5 | 단위 시험, 랩 시험 |
| S4-03 | VBG 공통 세션 | 미디어 프로세스 안에서 호 ↔ 봇 세션 연결, 오디오 큐(호당 상한, 넘치면 오래된 것 버림과 지표), 제어 메시지(재생 중단, 전환 요청 → `mctl` 이벤트로 시그널링에), 종료 원인, 토큰 인증(D-23) | `vbg/session.go` (신규) | VBG 약 8 | 1 | 단위 시험 |
| S4-04 | WebSocket 클라이언트 | RFC 6455: Upgrade 요청과 `Sec-WebSocket-Accept` 확인, 프레임 읽기·쓰기(우리 프레임 마스킹, 조각, 제어 프레임), ping/pong, close 코드, 메시지 크기·속도 상한, 하위 프로토콜 `vbgw.v0` | `vbg/ws/` (신규) | VBG 약 8 | 1.5 | 단위 시험, 퍼저 `FuzzWSFrame` |
| S4-05 | gRPC 클라이언트 | Go 1.24 `http.Transport`(HTTP/2와 h2c), gRPC 길이 접두 메시지, `content-type: application/grpc`, `grpc-status`/`grpc-message` 트레일러, 양방향 스트림, deadline, 메시지 크기 상한 | `vbg/grpc/` (신규) | VBG 약 5 | 2 | 단위 시험 |
| S4-06 | protobuf 인코딩 | `vbgw.proto` 메시지에 필요한 varint, length-delimited, oneof만 직접 구현. 모르는 필드는 건너뜀(호환성) | `vbg/pb/` (신규) | VBG 약 3 | 1 | 왕복 시험, 퍼저 `FuzzPB` |
| S4-07 | `cmd/vbgw` | 시그널링 실행 파일: SIP(UAS·UAC·B2BUA), 호 정책(전환 방식 D-20), 미디어 프로세스 풀(`mctl`), 설정(트렁크, 미디어 프로세스 주소, 전환 정책), 지표, 드레인 | `cmd/vbgw/` (신규) | VBG 약 4 | 1.5 | 두 프로세스 스모크 |
| S4-08 | 시험용 봇 엔진 | WebSocket 서버, 공식 gRPC 라이브러리를 쓴 서버(예: Python grpcio, D-22)로 에코, DTMF 응답, 전환 요청 | `test/botengine/` (신규, 스택 모듈 밖) | — | 1 | 교차 상호운용 확인 |
| 사용자 | 랩 시험 | 주의 깊은 전환(REFER+Replaces, B2BUA), 소프트폰 → Asterisk → vbgw → vbgw-media → 봇 엔진(WS, gRPC) 양방향 음성·DTMF·전환 | 랩 | — | — | 증빙 |
| 게이트 | **M4-B (01/26)** | B2BUA, 미디어 프로세스, 앵커링, Replaces, VBG 두 전송 점검. 밀린 것은 S6으로 넘길지 결정 | `docs/m4-gate-b.md` | — | 0.5 | 리뷰어 승인 |

공수 합계 약 11일(작업일 10일). 넘치면 S4-08 중 gRPC 교차 확인은 남기고 WebSocket 쪽 시험 클라이언트를 단순화한다.

### S4 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | S3 랩 마감 | 20261202-103121: 고객이 먼저 끊는 연결 호(A→B BYE) PASS, 40초 넘는 벨에서 `lease_expired=0`, `renewed=8`(임대 갱신 수정 확인). S3 랩 항목 끝 |
| 12/02 | S4-06 | `vbg/pb`: protobuf 와이어(varint, 64비트, length-delimited, 32비트), 모르는 필드 건너뜀, oneof 마지막 값. `vbg/msg.go`: v0 메시지 JSON·protobuf 부호화(protoc 바이트와 손으로 대조), `FuzzPB` |
| 12/02 | S4-04 | `vbg/ws`: RFC 6455 클라이언트. 핸드셰이크(16바이트 키, Accept 확인, `vbgw.v0` 필수, 확장 거부, Bearer 토큰), 프레임마다 새 마스크 키, 조각 이어 붙이기(사이의 ping 처리), 서버 마스크·예약 비트·긴 제어 프레임·비최소 길이 1002, UTF-8 아니면 1007, 64 KiB 넘으면 1009, close 코드 되받기, 10초 ping·30초 무응답 닫기. `FuzzWSFrame`. 커버리지 85 % |
| 12/02 | S4-05 | `vbg/grpc`: 표준 라이브러리 HTTP/2(h2c, Go 1.24 `http.Protocols`)로 양방향 스트림 하나. 길이 접두 메시지, 압축 표시 1이면 UNIMPLEMENTED, 크기 상한, 트레일러·Trailers-Only의 `grpc-status`·퍼센트 인코딩 `grpc-message`, HTTP 상태 대응, half-close. 연결 때 500 ms까지 응답 헤더를 기다려 토큰 거부를 200 전에 안다. `FuzzGRPCFrame` |
| 12/02 | S4-03 | `vbg.Session`: 봇 연결(3초)과 start, 발신자 소리는 1초 큐(차면 오래된 것 버림), 봇 소리는 10초 재생 큐(차면 읽기 멈춤, 흐름 제어), mark·clear(버려진 mark는 cleared), transfer·send_dtmf·hangup 이벤트, 초당 제어 50개·크기 상한, 끊기면 `bot_lost`, 지표. `media.Config.Pull`(재생 큐를 20 ms 틱에 연결, hold 중에는 묻지 않음 = S1 메모의 hold 중 재생 정지). `mediasrv` `start mode=bot`(봇 start 뒤 응답), 봇 이벤트를 mctl 이벤트로, `transfer_result` 명령, release 이유가 봇 `end`, 브리지하면 봇에 ok 다음 `end{bridged}`. `vbgw -bot`: 180 → 봇 연결 → 200(D-28), 실패면 503, 봇 hangup·끊김이면 BYE, 봇 transfer: `refer`(REFER), `bridge`(상담사 레그, 실패하면 발신자는 봇과 남음), `attended`(상담 호 뒤 REFER+Replaces). `vbgw-media -bot -bot-token` |
| 12/02 | 프로토콜 | **v0.2**: transfer `mode:"attended"` 추가(부 버전, 10장 규칙). `vbgw-protocol.md` 4장, `vbgw.proto` 주석. 확인 요청 |
| 12/02 | mctl 순서 | 결함: 한 호의 명령(transfer_result 다음 release)이 미디어 쪽에서 다른 고루틴에서 돌아 순서가 바뀌고, 시그널링 쪽 `DoAsync`도 고루틴마다 보내서 순서가 바뀔 수 있었다. 이제 `DoAsync`는 바로 보내고 응답만 고루틴에서 기다리며, 미디어 쪽은 같은 호 ID의 명령을 받은 순서대로 하나씩 처리한다(다른 호는 동시에). 시험 `TestCommandsInOrderPerCall` |
| 12/02 | S4-08 | `test/botengine`: WebSocket·gRPC 시험 봇 엔진(표준 라이브러리, 시험 도구). 삑 뒤 에코, DTMF 1 mark, 2 clear, * send_dtmf, 7 REFER, 8 주의 깊은 전환, 9 브리지, # hangup, 세션 기록(번호 없음). 스모크 `vbgw_bot.py`(WS: 180→200, 봇 경유 소리, 9로 브리지 전환, 상담사에 RTP. gRPC: #로 봇이 끊음) CI 추가. 공식 gRPC 라이브러리 교차 확인(VBG-025)은 사용자 컴퓨터에서(pip 필요, 이 세션은 네트워크 설치 불가) |
| 12/02 | S4-01 | `ua.Shards`: 다른 샤드의 다이얼로그를 이벤트로 조회하고 값 복사로 받음, 1초 시간 초과는 "없음", 진행 중 조회 상한, 대상 샤드에서 끝내기(BYE 또는 CANCEL). 100회 race 시험. `cmd/vbgw`에 연결 |
| 12/02 | S4-02 | `ua/replaces.go`: Replaces 읽기·쓰기(RFC 3891 §5 예시와 같은 인코딩), `ReferOpts.Replaces`(주의 깊은 전환 송신), 받은 INVITE: 둘 이상·형식 오류 400, 없음 481, 끝남 603(최근 끝난 다이얼로그 기억), early-only인데 확정 486, 우리가 받은 early 481, 정책 훅 거부 403, 수락하면 옛 다이얼로그 BYE(우리가 건 early면 CANCEL), `Supported: replaces`는 처리기가 있을 때만 |
| 12/02 | 랩 | `LAB_VBGW=1`에 봇 엔진 컨테이너(.22), 71XX는 봇(`-bot-prefix=71`), 봇의 상담사는 자동 상담사 7090. 요약기: 봇 호(180 다음 200, RTP), 봇 전환(브리지 RTP, 주의 깊은 전환 REFER·NOTIFY·BYE, REFER), 봇 엔진 세션 줄. 루프백 모의 랩으로 브리지·주의 깊은 전환 17개 판정 PASS. 절차 `field-test-m3.md` 13장 |
| 12/02 | 랩 봇 | **VBG-027, RFR-022 증빙.** 20261202-123512(WebSocket): 봇 호 5건, 판정 32개 모두 PASS. 브리지 전환 2건(상담사 레그 RTP 양방향), 주의 깊은 전환(REFER+Replaces 202, NOTIFY 100·200, 우리 A BYE, 상담 레그 정리), REFER 전환(NOTIFY 100·180·200), 봇 hangup. 봇 엔진 세션 끝 이유 bridged·bridged·transferred·transferred·bot_hangup. 20261202-124103(gRPC): 봇 호 4건 같은 결과, 봇 엔진 세션 4개 모두 grpc. 남은 호 1 FAIL 2건은 통계 시점 문제였다(마지막 통계 03:42:57에 호 4 진행 중, 호 4는 03:43:00에 정상 종료, 다음 통계 전에 down.sh). 랩 통계 2초 간격, down.sh 3초 대기, 요약기는 마지막 통계가 마지막 SIP보다 이르면 CHECK로 |
| 12/02 | 결정 | D-33: 봇 연동 규격 v0.2(transfer `mode:"attended"`) 승인 |
| 12/02 | 봇 엔진 여러 개 | `vbg.Targets`: `-bot`에 쉼표로 여러 주소, 차례로 쓰고 연결 실패한 주소는 30초 건너뜀, 실패하면 같은 연결 시간(3초) 안에서 다음 주소(주소마다 시간을 나눠 조용한 주소가 다른 주소의 시간을 다 쓰지 않게). 시험 `TestTargetsFailover` |
| 12/02 | B2BUA Replaces | `b2b`가 `ReplacesHandler`: 우리가 받은 A 레그만 교체 허용(우리 B 레그·모르는 호는 403). 교체 INVITE는 다른 샤드에 올 수 있어, 쌍의 샤드가 미디어 정보(mid, 주소)를 빌려주고 새 레그는 그 샤드에서 같은 미디어로 응답, 미디어 프로세스는 새 발신자로 `update`, 옛 A는 BYE, 봇 세션·상담사 레그는 그대로. 이후 끊기는 샤드 사이 이벤트로 양쪽에 전한다. 시험 `TestBotCallReplaced`(다른 샤드, 끝난 뒤 다시 오면 603). 한계: 교체된 A의 hold re-INVITE는 미디어에만 반영하고 상담사 레그로 넘기지 않는다 |
| 12/02 | S4-08 교차 | `test/interop`: 공식 grpcio 봇 서버(`grpcio_bot.py`, proto에서 그 자리에서 스텁 생성), 발신자·상담사(`call_bot.py`), 실행 `run_grpcio.sh`(Docker 없이). `BOT_IMPL=go`로 스크립트 자체를 확인(13개 PASS). grpcio 실행은 사용자 컴퓨터에서(`field-test-m3.md` 14장) |
| 12/02 | 교차 확인 | **VBG-025 증빙.** 사용자 Mac `run_grpcio.sh`(grpcio 1.86.0): 판정 14개 모두 PASS. 공식 grpcio 서버에 우리 gRPC 클라이언트(표준 라이브러리 h2c)가 붙고, 180 다음 200, 봇 경유 소리(110), 9로 브리지 전환과 상담사 RTP(20), #로 봇 hangup. 봇 쪽 세션 두 개 `grpcio`, 끝 bridged(transfer ok)·bot_hangup, 우리가 부호화한 start를 공식 protobuf가 읽음(version 0.2, rate 8000). 미디어 남은 호 0, 봇 연결 실패·끊김·프로토콜 오류 0 |
| 12/02 | 랩 grpcio | 20261202-133909(14.2: Docker 랩 미디어 프로세스 → Mac의 grpcio 봇): 봇 호 4건, 판정 22개 모두 PASS. 브리지(상담사 레그 RTP 1374/1370), 주의 깊은 전환(REFER+Replaces 202, NOTIFY 100·200), REFER(NOTIFY 100·180·200), 봇 hangup. 미디어 프로세스 봇 세션 4, 연결 실패·끊김·프로토콜 오류 0. 랩 안 봇 엔진 컨테이너 세션 0이라 4건 모두 랩 밖(grpcio) 봇으로 갔다. 요약기에 미디어 쪽 봇 연결 통계 줄과 판정, run-info에 봇 엔진 주소를 더했다 |
| 12/02 | M4-B 게이트 | `m4-gate-b.md` 작성: S3·S4 항목 모두 완료와 랩 증빙, 열린 요구사항 12건의 넘김 제안(S5 첫 주·S5 HA·S6), 판단할 것 4가지. 승인 대기 |

## 6. S5 (12/02 시작, M4-B를 앞당김 D-34): proxy, 소크, HA

목표: 스택을 stateful proxy로도 쓸 수 있고, 24시간 소크와 HA 1단계를 통과한다. 소크 장소는 S5 계획 때 정한다(D-26).

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S5-01 | stateful proxy 코어 | 요청 검증(§16.3), 대상 결정(Request-URI, Route, 정책 훅), 요청 전달 준비(Max-Forwards, Record-Route, Via), 응답 처리, 루프 검출(482), Max-Breadth(RFC 5393), 이중 Record-Route(RFC 5658, 전송이 바뀔 때) | `proxy/` (신규) | PRX 약 18 | 2.5 | 단위 시험 |
| S5-02 | 포킹 | 병렬·직렬 포킹, 응답 고르기(§16.7: 6xx 우선, 최저 클래스), 2xx는 모두 전달, CANCEL 전파(다른 가지 취소), Timer C(180초 갱신), 인증 응답 합치기(401/407) | `proxy/fork.go` | FRK 약 12 | 2 | 단위 시험, 랩: 두 echobot 포킹 |
| S5-03 | 소크 도구 | `tools/sipsim` 확장: 동시 호 N개 유지(RTP 포함), 시간당 생성, 결과·자원 시계열 수집(두 프로세스의 `/metrics`), 그래프용 CSV. 사용자 컴퓨터와 별도 서버 둘 다에서 실행 가능 | `tools/sipsim`, `test/soak/` | SOK 약 3 | 1 | 1시간 시험 실행 |
| S5-04 | 24시간 소크 | 동시 호 수백 개와 RTP, 시간당 호 생성, 두 프로세스의 고루틴·힙·fd·포트·타이머·대화 수 시계열, 누수 수정, AUT-019 실측 | `test/soak/` | SOK 약 5 | 1.5 (실행 24시간 별도) | 평탄 그래프, 실패율 기준 이하 |
| S5-05 | HA 1단계 | `/readyz`가 드레인·과부하·미디어 프로세스 상태를 반영, 드레인(새 호 503, 진행 중 호 마무리, 시간 초과 시 BYE), 재시작 시 포트·상태 정리, 앞단(Kamailio dispatcher 또는 DNS SRV 가중치) 넘김 시험 | `cmd/vbgw`, `cmd/vbgw-media`, `obs`, 랩 | HAA 약 8 | 1.5 | 노드 하나를 내렸을 때 새 호 100 % 다른 노드 |
| S5-06 | 랩 확장 | 우리 proxy 컨테이너와 echobot 두 대, vbgw 두 쌍(시그널링 + 미디어) + Kamailio dispatcher(HA 앞단) | `test/field/lab/` | — | 1 | `up.sh` 모드 |
| 사용자 | 랩 시험 | 포킹, CANCEL 전파, Timer C, HA 넘김, 소크 24시간 | 랩 | — | — | 증빙, 소크 보고서 |

공수 합계 약 9.5일. M4-B에서 넘어온 항목(D-34): B2B-013·014·015, ANC-008, WebSocket 교차 확인(첫 주), B2B-018·019, MCT-011·012·014·015(HA).

### S5 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | 결정 | D-34: M4-B 승인, 게이트를 12/02로 앞당기고 S5 시작 |
| 12/02 | 이월 | B2B-015 상담사 벨 상한(기본 60초, 넘으면 CANCEL, 발신자에 408). 시험: B2B-013(발신자 갱신 UPDATE가 상담사로 가지 않음, Session-Expires 안 넘김), B2B-014(상담사의 신뢰성 180은 우리가 PRACK, 발신자는 일반 180), ANC-008(브리지 중 무음 타이머 레그마다). **발견**: B2BUA가 UPDATE에 501을 냈다(Allow에 없어 규격 위반은 아니나 UPDATE로 갱신하는 장비가 많다). `B2B.OnUpdate`: 갱신은 그 레그에서만 답하고, offer는 그 레그 미디어로 답한다 |
| 12/02 | S5-05 HA 1단계 | `b2b.MediaPool`: 미디어 프로세스 여러 개(`vbgw -media a,b`), 프로세스마다 연결을 유지하고 끊기면 다시 붙음(0.2초부터 2초까지 늘림), 새 호는 호가 가장 적은 곳, B 레그는 A와 같은 곳(MCT-011), 드레인·포트 없음·상한이면 다음 곳(MCT-012), 연결이 끊긴 뒤 2초 안에 돌아오면 `sync`로 호 유지(MCT-010), 아니면 그 프로세스의 호를 `released/media_lost`로 끝내 양쪽 BYE(MCT-009). **vbgw는 미디어가 죽어도 내려가지 않는다(MCT-015).** 스모크 `vbgw_media_ha.py`: 두 미디어에 호 하나씩, 하나를 kill → 그 호만 2.0초 뒤 BYE, 다른 호 에코 유지, 새 호는 살아남은 쪽, 되살린 미디어로 다시 배정. 미디어 쪽 호의 연결 포인터 경쟁 상태도 고침 |
| 12/02 | 고아·지표 | B2B-018: 한쪽 레그만 남은 쌍을 32초 뒤 정리하고 센다(샤드마다 1초 점검). B2B-019: 상담사 레그 시도·응답·4xx/5xx/6xx·무응답·벨 초과·고아·교체·미디어 유실 수. MCT-014: mctl 명령 왕복 시간 구간(1·5·20·100·500 ms 이하, 그 위)과 시간 초과 합계. `vbgw -stats` 줄에 미디어 상태(살아 있는 수, 프로세스별 호 수, 유실·재연결·sync·정리·넘김) |
| 12/02 | 교차 확인 키트 | `test/interop/ws_bot.py`(Python `websockets` 서버), `run_interop.sh`(grpcio, websockets, go, go-ws), `run_ws.sh`. go-ws·go 자체 확인 13/13 |
| 12/02 | 결정 | D-35: 소크(S5-03, S5-04, SOK-001~008)는 M5 끝난 뒤로. D-26(소크 장소)도 그때 정한다 |
| 12/02 | S5-05 HA 나머지 | `vbgw -admin`: `/healthz`, `/readyz`(503 원인 `draining`, `no media process`, `no bot engine`, `overloaded`(`-max-calls` 90 %)), `/metrics`(호·레그·상담사 레그 결과·미디어·mctl 왕복). SIGTERM 드레인(`-drain` 기본 120초): 새 INVITE·OPTIONS 503 + Retry-After, 진행 중 호 유지, 호가 다 끝나면 바로, 아니면 시간 뒤 양쪽 BYE(`B2B.Shutdown`) 후 종료. 신호 한 번 더면 바로 BYE. 봇 상태: `vbgw-media -bot-probe`(TCP, 기본 5초) → mctl `stats`의 `bot` → `MediaPool.BotUp`(2초 질의), 봇 전용 모드에서만 준비 조건. `vbgw-media`도 SIGTERM이면 새 호를 거절(vbgw가 다른 미디어로 보냄)하고 호가 끝나기를 기다린다. 운영 문서 `operations-vbgw.md`(HAA-008). 스모크 `vbgw_drain.py`(CI): 과부하 503, 드레인 503, 진행 중 호 에코, 3.1초 뒤 BYE, 종료 0, 봇 엔진 없음 503 → 붙으면 200. 시험 도구: HA 스모크의 BYE 대기가 recv 한 번(2초)이라 2.0초 BYE와 경계에서 실패하던 것 고침 |
| 12/02 | S5-01 stateful proxy | `proxy/`(샤드마다 하나, 스택의 TU): 요청 검증(416, 483, Max-Forwards 0인 OPTIONS는 200, 420), 루프와 나선(우리 branch 끝에 루프 해시, 같으면 482), 경로 전처리(strict router가 넣은 우리 RR, 맨 위 우리 Route 제거, 이중 RR 둘 다), 대상 결정(다른 도메인·대화 중·Route 있음은 Request-URI, 우리 도메인은 정책 훅, 없으면 480/정책 코드), 전달(Max-Forwards, Record-Route, Max-Breadth, strict 다음 홉), 응답(우리 Via 제거, 100 흡수, 1xx·2xx 즉시, 503→500, 전송 오류=503, non-INVITE에 우리 408 없음), 2xx 재전송·2xx ACK·떠도는 응답은 트랜잭션 없이, 전송이 바뀌면 RR 두 개, 컨텍스트 상한 503, 지표. 스택: `SendHop`(전송·sent-by·branch 꼬리 지정), `SendStateless`. 헤더 `RemoveFirst`, `SetValues`. 차이 하나: INVITE가 없는 CANCEL은 RFC가 "상태 없이 넘긴다"이나 우리 스택은 CANCEL도 서버 트랜잭션으로 주므로 클라이언트 트랜잭션으로 넘기고 응답을 되돌린다(밖에서 보이는 동작은 같다) |
| 12/02 | S5-02 포킹 | q 순서 직렬, 같은 q 병렬(`-parallel`이면 모두 병렬), 첫 2xx 뒤 나머지 CANCEL(2xx는 모두 위로), 6xx면 나머지 CANCEL·새 가지 없음, 고르기(6xx, 가장 낮은 클래스, 같은 클래스면 먼저 온 실제 응답), 401·407 인증 헤더 합치기, 3xx 재귀(설정), Timer C(185초, 1xx마다 다시, 울리면 CANCEL, 무응답이면 408), 직렬 그룹 시간(설정), 가지 상한 10, CANCEL 보낸 INVITE가 64*T1 동안 최종 응답이 없으면 트랜잭션 정리(`ict.cancelGuard`, FRK-008). `cmd/sipproxy`(정적 표 `-route user=uri|q,...`, `-tcp`, `-admin`, SIGTERM 드레인). 시험 14개(커버리지 87 %), 스모크 `sipproxy_fork.py`(CI): 병렬 두 곳 울림 → A 200, B CANCEL·487은 발신자에 안 감, ACK·BYE가 RR로, 직렬 A 486 → B 200, 발신자 CANCEL → 487, 자기 자신이 대상이면 482. stateless 모드(PRX-019~023)는 계획대로 S6-02 |
| 12/02 | S5-06 랩 확장 | `LAB_PROXY=1`: 트렁크 자리에 `sipproxy`, 뒤에 echobot 두 대, 표 7000(병렬), 7201(병렬, 한쪽 CANCEL), 7202(직렬), 7203(Timer C 10초). `LAB_HA=1`: Kamailio dispatcher(OPTIONS 2초, round robin, 503이면 다음 노드) 뒤 vbgw 두 쌍. 분석기 `analyze_proxy.py`, `analyze_ha.py`, `finish-proxy.sh`, `finish-ha.sh`. 루프백 리허설(가짜 장비·가짜 dispatcher, 실제 바이너리): proxy 30/30 PASS, HA 5/5 PASS(드레인 뒤 새 호 9/9 vbgw2, 그 사이 503 받은 호 1건 다른 노드로, 진행 호 드레인 5.4초 뒤 BYE). 절차 `field-test-m3.md` 15·16장 |
| 12/02 | 결함 | 미디어 프로세스: 브리지된 두 레그를 동시에 release 하면(호마다 다른 명령 큐) 두 레그의 relay·peer 필드를 함께 고쳐 경쟁 상태(race 검출기, 새 시험 `TestPoolCommands`에서 발견). 브리지 상태를 서버 잠금 하나로 보호. b2b 커버리지 80 % |
| 12/02 | 결정 | D-36: 아름다운 종료. 봇 규격 v0.3(`shutdown` 예고), 상담사 호는 REFER+Replaces로 장비에 넘김, soft 60초·hard 120초·상담사 상한 5분, 기본 종료 안내 + `-farewell` |
| 12/02 | 아름다운 종료 | 봇 규격 0.3: `GatewayMessage.shutdown{deadline_ms, reason}`(JSON·protobuf). mctl `shutdown`, `farewell`(봇 `end{gateway_shutdown}`, 브리지 해제, 안내 재생, `duration_ms`). `b2b.Drain`: 응답 전 503 + Retry-After(상담사 CANCEL), 봇 호 예고, 상담사 호 REFER+Replaces 넘김(실패면 유지). `b2b.Wind`: soft(봇 호), hard(상담사 호 외), agent(전부) 단계에서 안내 후 BYE, BYE에 `Reason: SIP;cause=503;text="gateway shutdown"`(`Dialog.ByeReason`). `vbgw -drain-soft 60s -drain 120s -drain-agent 5m`, 두 번째 신호면 바로 마지막 단계. `vbgw-media -farewell`(WAV 8 kHz 16비트 모노 15초 이하, 없으면 내장 차임), `tools/make-farewell.sh`(Mac 한국어 음성). 시험 봇 `-on-shutdown hangup/transfer/ignore`. 시험: b2b 3개(넘김 성공, 넘김 실패 뒤 상한에서 양쪽 안내·Reason, 벨 중 503과 봇 예고·안내), mediasrv 2개(WAV, 예고·안내 재생). 스모크 `vbgw_drain.py`: 에코 호는 soft에 안내 36프레임 뒤 4.1초에 BYE(Reason 503), 봇 호는 봇이 0.4초 만에 끊음. 랩 16장에 상담사 넘김 단계, 루프백 HA 리허설 다시 통과 |
| 12/02 | 랩 proxy | **PRX-025, FRK-012 증빙.** 20261202-151752(`LAB_PROXY=1`): 30개 중 29 PASS. 7201 병렬(echobot1 200 직후 7093 가지 CANCEL, 487은 위로 안 감), 7202 직렬(7092 486 뒤 3.0초에 echobot2, 위로 200), 7203 Timer C(마지막 1xx 뒤 10.0초 CANCEL, 위로 487), 모든 가지 Max-Forwards −1·Record-Route·다른 branch, 대상의 100 흡수, ACK·BYE가 proxy 경유. 7000(echobot 두 대가 모두 200) 1건 FAIL은 Asterisk 쪽: 두 번째 2xx(다른 To 태그)를 첫 대화의 태그로만 ACK하고, 첫 대화의 원격 대상을 두 번째 Contact로 바꿔 BYE를 엉뚱한 echobot에 보냈다(481). 그래서 두 번째 echobot은 200을 32초 재전송했다. proxy는 2xx를 모두 위로, ACK·BYE를 Request-URI대로 넘겼다(RFC 대로). 요약기는 이 경우를 장비 한계 CHECK로 바꿨다. FRK-010은 단위 시험으로 본다 |
| 12/02 | 랩 HA | **HAA-007 증빙.** 20261202-152728(`LAB_HA=1`, Kamailio 5.6 dispatcher, D-36 이전 커밋 44f5723): 새 호 8건, 드레인 전 두 노드에 번갈아(V2·V1·V2·V1). vbgw1 SIGTERM 뒤 감시가 503을 본 다음 새 호 4건 모두 vbgw2(100 %, vbgw1로 간 것 0). vbgw1에서 진행 중이던 호는 드레인 중 계속되다 발신자가 끊었고, 그 뒤 vbgw1 종료. 판정 3개 PASS. down.sh가 다음 up.sh가 만든 빈 폴더(-153133)에서 돌아 vbgw 로그는 수집되지 않았다(요약은 캡처로 다시 만듦) |
| 12/02 | WebSocket 교차 | `run_ws.sh` 첫 실행 FAIL(호 흐름 시간 초과, vbgw가 INVITE를 받지 못함: 호 0). websockets 서버 자체는 떴다. 키트가 vbgw를 띄우고 0.8초만 기다렸는데 vbgw는 미디어 연결 뒤에야 듣는다. 이제 `vbgw listening`을 기다린다(최대 10초). 미디어의 봇 TCP 감시가 Python 서버에 핸드셰이크 오류 로그를 남겨 키트에서는 끔(`-bot-probe 0`). go·go-ws 자체 확인 13/13 |
| 12/02 | 교차 확인 | **VBG-025 WebSocket 쪽 증빙.** 사용자 Mac `run_ws.sh`(Python websockets 15.0.1): 14개 모두 PASS. 180 다음 200, 봇 경유 소리 109, 9로 브리지 전환(상담사 RTP 20), #로 봇 hangup, 봇 쪽 세션 2개(`bridged` ok, `bot_hangup`), 우리 start를 다른 구현이 읽음(version 0.3, rate 8000). 연결 실패·끊김·프로토콜 오류 0 |
| 12/02 | 랩 상담사 넘김 | **D-36 상담사 호 넘김 첫 확인.** 20261202-154859(`LAB_HA=1`, 커밋 8bbe506): 7090(자동 상담사) 통화 중 두 vbgw에 SIGTERM → vbgw1이 고객 쪽에 REFER(Replaces) → Asterisk 202, NOTIFY 100·200 → vbgw1 BYE → 200. 모두 같은 0.1초 안. 두 vbgw는 호가 0이 되자 약 3초 안에 종료. proxy 요약 다시 만듦(29 PASS, CHECK 1: 7000 장비 한계). 요약기 고침: 드레인 뒤 새 호가 없으면 FAIL이 아님, 노드가 감시보다 먼저 끝나도 넘김을 셈. 이번 HA 실행은 down.sh 기록이 없어 vbgw 로그 미수집 |
| 12/02 | 랩 상담사 넘김 | 사용자 확인: SIGTERM 뒤에도 7090 에코가 계속 들렸다. 넘김 시험 통과 |
| 12/02 | **S5 마감** | 완료: S5-01 proxy, S5-02 포킹, S5-05 HA(미디어 여러 개, 미디어 끊김 처리, admin·readyz·드레인, 아름다운 종료 D-36), S5-06 랩(proxy, dispatcher HA), M4-B 이월 12건. 랩 증빙: PRX-025·FRK-012(29 PASS, CHECK 1 장비 한계), HAA-007(100 %), 상담사 넘김, WebSocket·gRPC 교차 확인(VBG-025). 넘긴 것: S5-03·04 소크(D-35, M5 뒤), stateless proxy(계획대로 S6-02), RSV-019(S6-03). 열린 질문: 포킹된 두 번째 2xx를 proxy가 직접 정리하는 선택 옵션(답 대기) |

## 6-1. S6 (02/10 ~ 02/16): 남은 항목과 종합 시험

| ID | 항목 | 세부 작업 | 패키지·파일 | 요구사항 | 공수 | 완료 기준 |
| --- | --- | --- | --- | --- | --- | --- |
| S6-01 | 녹취 탭 | 미디어 프로세스의 앵커링 중 두 방향을 PCM으로 디코딩해 콜백 또는 WAV 파일로, `mctl` 명령으로 켜고 끄기, 녹취 중 지연 영향 없음 | `media/relay.go`, `cmd/vbgw-media` | ANC 약 4 | 1 | 시험, 랩에서 녹취 파일 청취 |
| S6-02 | stateless proxy | 트랜잭션 없이 전달, branch 결정적 생성(§16.11), 결정적 대상 순서(RSV-017), 응답은 Via로 | `proxy/stateless.go` | PRX 약 6 | 1 | 단위 시험 |
| S6-03 | 밀린 항목 | S1~S5에서 넘어온 것 | — | — | 2 | 각 항목의 완료 기준 |
| S6-04 | 랩 종합 시험 | 직접, SBC, DNS, 전환(REFER, Replaces), B2BUA와 녹취, vbgw 두 프로세스(WS, gRPC), proxy 포킹, HA를 한 절차서로. 사용자가 실행하고 Claude가 분석 | `test/field/` | — | 1 | 증빙 묶음 |

### S6 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | 시작 | S5 마감 직후 S6 시작(계획보다 앞당김) |
| 12/02 | S6-01 녹취 탭 | `media.Relay.SetTap`: 브리지 두 방향을 8 kHz 16비트 PCM으로 디코딩해 방향·RTP 타임스탬프·도착 시각과 콜백에(ANC-011). 콜백은 자기 고루틴, 큐 2초, 넘치면 버리고 셈, 중계는 그대로(ANC-012, 막힌 콜백 시험). DTMF는 녹취하지 않음. `media.WAVRecorder`: 두 채널 WAV(채널 1 이 호 쪽, 채널 2 상대), 방향마다 첫 패킷 도착 위치에서 RTP 타임스탬프대로 놓아 빈 구간은 무음, 한쪽이 멈추면 1초 뒤 다른 쪽만 써 나감, 길이 상한(기본 4시간)(ANC-013). mctl `record{on}`(브리지 전에 켜면 브리지 때 시작, 브리지가 풀리거나 호가 끝나면 닫힘, 파일 이름은 mctl 호 ID). `vbgw -record`(브리지마다 녹취), `vbgw-media -record-dir -record-max`. 스모크 `vbgw_two_process.py`: B2BUA 호 녹취 파일 2채널 8 kHz, 고객 소리 확인. 랩 `LAB_VBGW=1`은 녹취를 증빙 폴더 `recordings/`에 두고 요약에 파일 수·길이·채널별 소리 시간만 적는다(`analyze_recordings.py`) |
| 12/02 | S6-02 stateless proxy | `proxy.Stateless`: 전송의 처리기로 바로 붙는다(트랜잭션 없음). branch는 받은 요청의 맨 위 Via branch·sent-by, From 태그, Call-ID, CSeq 번호, Request-URI에서(PRX-019). To 태그와 메서드는 뺐다: CANCEL과 non-2xx의 ACK가 INVITE와 같은 branch여야 다음 홉이 짝짓는다. 대상은 하나(가장 높은 q, 같으면 첫째), 결정적 resolver 순서(PRX-020, RSV-017), 우리 도메인의 CANCEL·ACK도 정책으로 같은 대상(PRX-022). 응답은 우리 Via를 지우고 다음 Via로(received·rport, PRX-021), 아니면 버림. 루프는 Max-Forwards로만(§16.11에서 선택). `sipproxy -mode stateful|stateless`(PRX-023). 스모크: 재전송·CANCEL이 INVITE와 같은 branch, 180·487 되돌림 |
| 12/02 | S6-03 밀린 항목 | RSV-019(S2에서 이월): UDP로 보낼 요청이 1300바이트에 가까우면 스택에 TCP가 있을 때 TCP로(§18.1.1). TCP 연결이 실패하면 응답 전 트랜잭션을 UDP로 다시 보낸다(Via도 UDP, `Fallbacks` 지표). `transport.Mux.Has`. 시험 `TestLargeRequestOnTCP`(큰 요청 TCP, 작은 요청 UDP, TCP 없는 상대로 UDP 재전송). `reqcheck -evidence docs/evidence.md`: 랩·검토로 닫은 10건(B2B-020, FRK-012, HAA-007, HAA-008, PAI-007, PRX-025, RFR-022, RSV-022, VBG-025, VBG-027)을 증빙 표로, CI의 skip은 ANC-014(S6 랩) 하나만 남음. 요구사항 633건 중 632 |
| 12/02 | S6-04 랩 종합 시험 | `field-test-m3.md` 17장: 직접, SBC, DNS, VBGW(B2BUA·봇 WS·전환 세 가지·녹취), VBGW gRPC, proxy, HA(넘김·봇 예고·상담사 넘김), 선택으로 종료 안내(`LAB_BOT_ON_SHUTDOWN=ignore`) 여덟 단계. `collect-m4.sh`가 증빙 폴더들의 `summary.txt`만 한 파일로 모은다(공유 전 점검 포함). 사용자 실행 대기 |
| 12/02 | 종합 시험 | 17장 여덟 단계(`m4-summary-20261202-1740.txt`). ① 직접 20261202-170731: 22개 PASS(에코 97 %, DTMF 8/8, hold 2, 세션 갱신 4, PAI). 첫 시도 -170425는 INVITE 없음(호를 걸기 전 마감한 것으로 봄). ② SBC -171019: 22개 PASS(에코 97 %, DTMF 22/22, hold 1). ③ DNS -171239: 발신 호·넘김 1·질의 6 PASS, CHECK 3(이 단계는 DTMF·hold·장시간 없음). ④ VBGW WS -171425: 63개 PASS(B2BUA 4호, 봇 4호와 전환 세 가지), 녹취 3개: 상담사 호 2개는 두 채널에 소리(3.3초, 1.2초), 봇 브리지 호 1개는 두 채널 모두 최대 진폭 276(말소리 없음, CHECK). ⑤ VBGW gRPC -172001: 13개 PASS, 봇 브리지 녹취 최대 1052(말소리 없음, CHECK). ⑥ proxy -172136: 29 PASS, CHECK 1(장비 한계, 지난번과 같음). ⑦ HA -172455: 드레인 뒤 새 호 4/4 vbgw2, 진행 중 봇 호는 예고 뒤 봇이 끊음(0.4초), 7090 상담사 호 REFER+Replaces NOTIFY 200으로 넘김, 노드 재시작 뒤 복귀. ⑧ 종료 안내 -173110(봇이 예고 무시): soft 10초 뒤 안내, 드레인 시작 16.5초 뒤 BYE(Reason 503). 녹취 판정은 파일마다 채널별 최대 진폭과 0 아닌 샘플 수만 셌다(내용은 듣지 않음) |
| 12/02 | 사용자 확인 | 녹취 1·2 두 채널 잘 들림 → **ANC-014 닫음**(요구사항 633건 모두 닫힘, CI skip 없음). 봇 브리지 뒤 말하지 않음 → 그 녹취의 CHECK는 정상. **종료 안내가 들리지 않음** |
| 12/02 | 종료 안내 조사 | -173110의 집계: 미디어 프로세스는 안내 파일(7.8초)을 읽었고, `farewell` 뒤 7.8초 기다려 BYE(Reason 503)를 보냈다(시각 일치). 그런데 **드레인 18초 전(통화 시작 57초 뒤)부터 봇으로 가는 소리(to_bot)와 봇 소리(from_bot)가 멈춰 있었다.** 수신 무음 30초 타이머는 울리지 않았으니 RTP 또는 RTCP는 계속 왔다(재생하지 않는 PT나 CN일 수 있음). 같은 때 SIP 변화는 없고, Asterisk 로그에는 두 채널이 끝날 때 `native_rtp` 브리지를 떠났다고 나온다(시작은 `simple_bridge`): Asterisk가 통화 중 브리지 방식을 바꾼 것으로 보인다. 루프백 재현에서는 안내 소리가 나가고(차임, WAV 모두), SSRC·순서 번호가 바뀌어도 수신이 이어진다. 결론 보류: 랩에서 RTP 집계로 다시 본다. 함께 고친 것: RTP가 끊긴 구간을 봇에 무음 프레임으로 채움(규격 3장에 적혀 있었으나 구현이 없었다, `media.Config.FillGaps`), 미디어 `-stats`에 받은 RTP·재생 안 한 PT·CN·빈 구간·보낸 RTP·안내 프레임, HA 요약에 그 줄 |
| 12/02 | 종료 안내 재시험 | 20261202-175621: 통화 109초 동안 RTP 끊김 없음(받음 5416, 보냄 5429), 안내 389프레임(7.8초) 뒤 BYE(Reason 503), 사용자가 안내를 들음. 지난번의 수신 끊김은 재현되지 않았다 |
| 12/02 | **S6 마감** | S6-01~04 완료, 요구사항 633/633. M4 게이트 시작(`m4-gate.md`, 에이전트 검수 5종) |

## 7. 게이트 (02/17 ~ 02/19)

| ID | 항목 | 세부 작업 | 공수 |
| --- | --- | --- | --- |
| G-01 | 에이전트 검수 | rfc, security, design, function, service 5종. 반려 사항 수정 | 2 |
| G-02 | 문서와 판정 | `m4-gate.md`, 요구사항 상태, `architecture.md`(두 프로세스 구조) 갱신, 리뷰어 승인 | 1 |

### 게이트 진행 기록

| 날짜 | ID | 결과 |
| --- | --- | --- |
| 12/02 | 준비 | GitHub 저장소 내려받기본에서 이어서 시작. build·vet·gofmt 통과, `go test -race`에서 `TestUDP_UnknownSchemeAnswers416` 간헐 실패(카운터를 응답 뒤에 올림) → 시험이 카운터를 기다리게 수정. `reqcheck` 633/633 |
| 12/02 | G-01 | 에이전트 검수 다섯 관점(RFC, 보안, 설계, 기능, 서비스). 모두 조건부 승인, P0 0, P1 28(겹침 합쳐 25), P2 36. `review-m4.md`, 원래 보고서 `review-m4/` |
| 12/02 | G-01 반영 | P1 25건 모두 수정, 회귀 시험 19개 추가(시험 함수 662). 주요: 수신 무음 타이머(D1), 전환 실패 뒤 레그 상태(D2), mctl 쓰기 큐(D3), 미디어 풀 늦은 alloc·alloc 중 해제(F1, F2), 드레인 중 생긴 상담사 호 넘김(F3), proxy Timer C·3xx 상한·다음 서버·Post 재시도·신뢰 경계(R1~R3, S5, S1), REFER 앞 NOTIFY(R4), B 실패 코드 매핑(R6), 봇 전환 허용 목록(S2), vbgw 접근 목록 강제(S3), DNS TTL 상한(S4), 시작 검증(V2, V4), `/readyz` 미디어 용량(V3), 로그 식별자(V5), 장애 격리 연결(V7), `-bot-lost`(F4). P2 중 F7(데이터 경쟁), F8(불안정 시험), S6(호 ID) 수정 |
| 12/02 | G-02 | `m4-gate.md` 2·3·4·5장, `README.md`, `architecture.md`(M4 구조, 두 프로세스 배치), `requirements/status.md` 10-M4, `operations-vbgw.md` 1-1장·종료 순서, `decisions.md` D-37(제안) 갱신. `go test -race -count=2 ./...`, CI 스모크 9개, `reqcheck` 633/633, 커버리지 89.1 % |
| 12/02 | P2 (D-38) | 검수 P2 36건 모두 처리. 프로토콜·보안(R7~R13, S7~S12), 기능·운영(VBG-007 `-bot-hangup`, F9~F13, V4, V9~V14, D4, D7, D11, `POST /drain`, vbgw-media `-admin`, 녹취 디스크 여유 감시), 구조 정리(D5, D6, D10, D12, 동작 변화 없음, 복잡도 30 상한과 gocyclo). 시험 함수 694, CI 스모크 10개, `reqcheck` 633/633, 커버리지 89.4 %. 남은 것: RFR-018 UAS early 481 시험의 약점(M5) |
| 12/02 | 판정 | 조건부 통과. 리뷰어 승인, 랩 17장 재실행, GitHub CI(golangci-lint) 확인을 기다린다 |

## 8. 스프린트 사이 의존과 위험

| 의존 | 영향 |
| --- | --- |
| S1-06(`ua` 공통 계층) → S2-06(REFER), S3-02(B2BUA) | S1-06이 밀리면 둘 다 밀린다. S1 리뷰에서 반드시 끝나 있어야 한다 |
| S2-01(URI 목적지) → S5-01(proxy 대상 결정) | proxy가 resolver를 쓴다 |
| S1-10(미디어 프로세스 설계) → S3-03, S3-04 | 경계와 `mctl` 규격이 S1 리뷰에서 승인되어야 S3에 구현한다 |
| S3-03·04(`mctl`, 미디어 프로세스) → S3-05(앵커링), S4-03~07(VBG, vbgw) | 앵커링과 봇 엔진이 모두 미디어 프로세스 안에 산다 |
| S4-03(VBG 공통 세션) → S4-04, S4-05 | WebSocket과 gRPC가 같은 세션 모델 위에 선다 |
| S5-03(소크 도구) → S5-04(소크 실행) | 도구를 S5 첫 주에 끝내야 둘째 주에 24시간을 돌린다 |

미룰 순서: 일정이 밀리면 ① S6-02 stateless proxy ② S6-01 녹취 탭의 WAV 파일 저장(콜백만 남김) ③ S5-03 소크 도구의 그래프 부분 ④ REG(P2, 원래 계획 밖) 순으로 M5에 보낸다. P0(S1, S2)와 미디어 프로세스 분리(S3)는 미루지 않는다.

## 9. 회고 기록

| 스프린트 | 잘된 것 | 바꿀 것 |
| --- | --- | --- |
| S1 | | |
| S2 | | |
| S3 | | |
| S4 | | |
| S5 | 랩 리허설(루프백, 가짜 장비·dispatcher, 실제 바이너리)을 먼저 돌려 사용자 랩 첫 실행이 대부분 통과했다. race 검출기가 브리지 경쟁 상태를 잡았다 | 시험 키트의 고정 대기(0.8초)가 Mac에서 모자랐다: 프로세스 준비는 로그·포트로 기다린다. `down.sh`가 HA 실행에서 두 번 빠졌다: 절차서 마지막 줄을 눈에 띄게, 다음 `up.sh`가 이전 실행의 마감 여부를 알려 주게 |
| S6 | 랩 종합 시험을 한 절차서로 묶어 사용자 실행 한 번에 여덟 단계 증빙을 모았다. 종료 안내 무음은 재시험으로 재현되지 않았다 | 게이트 검수에서 P1 25건이 나왔다. 대부분 "정상 경로 밖"(늦은 응답, 실패 뒤 재시도, 잘못된 설정, 신뢰하지 않는 출처)이었다. 다음 마일스톤부터는 스프린트마다 실패 경로 시험과 시작 검증을 완료 기준에 넣는다 |
