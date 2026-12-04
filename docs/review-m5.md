# M5 에이전트 검수 결과 (G-01)

검수일: 2026-12-03~04. 기준은 `m5-sprints.md`의 G-01이다. 다섯 관점(RFC 준수, 보안, 설계, 기능, 서비스 운영)을 독립 에이전트가 맡았다. 각 에이전트는 원본을 바꾸지 않았다. 자기 복사본에서 코드를 읽고 재현 시험을 돌려 판정했다.

검수를 시작할 때(main `cc79a9a`, PR #7 병합 직후) 상태는 다음과 같았다.
- 요구사항: 792/813 추적. 21건은 실장비·랩 항목이라 `-skip`으로 둔다.
- 정적 검사: `go vet`, gofmt, golangci-lint 통과.
- 시험: `go test -race ./...`와 스모크 15종 통과.

각 관점의 원래 보고서는 [review-m5/](review-m5/)에 그대로 둔다. 보고서에 나오는 `/tmp/...` 경로는 검수용 복사본이며 남기지 않았다.

## 1. 판정

| 관점 | 판정 | P0 | P1 | P2 | 핵심 |
|---|---|---|---|---|---|
| 보안 | 조건부 승인 | 0 | 3 | 7 | 위조 패킷으로 SRTP SSRC 표 채우기, 상대만 재키할 때 우리 키스트림 재사용, 트렁크 없는 출발지의 입장 우회 |
| RFC 준수 | 조건부 승인 | 0 | 4 | 8 | 재키(= S2), MKI 있는 crypto 줄, TLS Contact가 UDP로 풀림, From으로 만든 `screen=yes` RPID |
| 설계 | 조건부 승인 | 0 | 6 | 10 | Close 뒤 CDR Emit panic, 등록 트랜잭션 대조 없음, re-INVITE가 ICE 경로를 되돌림, SRTCP 경합, RPID 신뢰 경계, 구조 문서 |
| 기능 | 조건부 승인 | 0 | 5 | 9 | proxy 슬롯이 응답 뒤 32초 잡힘, 번호 변환이 호출자 대화를 바꿈, 다중 인터페이스 은닉 누출, 등록 동시 진행, Stop이 바인딩을 남김 |
| 서비스 운영 | 조건부 승인 | 0 | 9 | 13 | 훅 재시도 멈춤, 디스크 가득 뒤 CDR 줄 손상, SIGHUP에 종료, 지표 중복, 틀린 토큰 무제한, 등록 손실에 전체 not ready, 등록 로그 없음, 키 교체 절차 |

다섯 관점 모두 **P0 없이 조건부 승인**이다. 관점끼리 겹치는 지적을 하나로 합치면 P1은 23건이다(S1·R5, S2·R1, R4·D5, D1·F8·V8, D2·F4, S5·V5는 같은 결함이다). **23건 모두 이번에 고쳤다**(2장). 고치는 김에 같이 닫힌 P2와 값싼 P2 몇 건도 고쳤다(2.6). 나머지 P2는 3장에 남긴다.

## 2. 이번에 고친 것 (회귀 시험 포함)

시험 이름 옆의 "변이 확인"은 수정을 되돌렸을 때 그 시험이 실패하는 것을 직접 확인했다는 뜻이다. 브랜치는 `m5-gate`다.

### 2.1 보안·암호

| ID | 내용 | 시험 |
|---|---|---|
| S1 (R5) | SRTP·SRTCP 수신이 인증 전에 새 SSRC를 표(16개)에 넣었다. 위조 패킷 16개면 표가 차서 진짜 상대의 새 SSRC가 거부됐다. 이제 인증이 성공한 뒤에만 새 SSRC를 저장한다 | `srtp.TestForgedSSRCsDoNotFillTable` (SRT-006) |
| S2 (R1) | 상대만 키를 바꾼 re-INVITE에서도 우리 송신 문맥을 새로 만들어, 같은 키로 인덱스가 0부터 다시 시작했다(키스트림 재사용, RFC 3711 §9.1). 이제 방향별로 판단해 바뀌지 않은 쪽 문맥과 인덱스를 유지한다 | `media.TestSetSRTPKeepsOrReplaces` 보강 |
| R2 | MKI가 있는 `a=crypto` 줄을 받아들였지만 우리 변환에는 MKI 필드가 없어 모든 패킷이 인증 실패했다. 이제 MKI 줄은 쓸 수 없는 줄로 보고 다음 줄(또는 SRTP 없음)을 고른다 | `sdp` crypto 표 시험에 `\|2^31\|1:1` 추가 |
| D4 | rtcp-mux일 때 수신 고루틴과 RTCP 처리 고루틴이 SRTCP 수신 문맥을 함께 썼다. 이제 잠금 아래에서 쓰고 새 버퍼로 복호한다 | `go test -race` 전체 |
| S3 | proxy가 To 태그 없는 INVITE만 트렁크 입장 검사를 했다. To 태그를 위조한 INVITE나 대화 밖 MESSAGE·REGISTER는 트렁크 없는 출발지에서도 통과했다. 이제 트렁크 없는 출발지는 우리 Route를 거친 대화 안 요청, ACK, CANCEL만 보낼 수 있다. 우리 Route를 거치지 않은 INVITE는 To 태그가 있어도 새 호처럼 입장 검사를 받는다 | `proxy.TestProxySBCNoBypass` |
| R4 (D5) | 프로파일 `pai+rpid`가 PAI가 없으면 호출자가 고른 From으로 `Remote-Party-ID ...;screen=yes`를 만들었다. 또 PAI는 신뢰 경계에서 지웠지만 RPID는 지우지 않았다. 이제 받은 PAI로만 RPID를 만들고, `Privacy: id` 호에는 만들지 않는다. `ua.StripPAI`가 RPID도 함께 지운다 | `b2b.TestRPIDOnlyAsserted`, `ua.TestStripPAI` 보강 |

### 2.2 proxy와 SBC

| ID | 내용 | 시험 |
|---|---|---|
| F1 | 트렁크 슬롯을 응답 문맥이 지워질 때(2xx 뒤 Timer L, 약 32초) 반납했다. 그래서 `max_calls`가 동시 INVITE 수가 아니라 32초당 호 수처럼 동작했다. 이제 최종 응답을 위로 보낼 때 한 번 반납한다 | `proxy.TestProxySBC` 보강(200 직후 슬롯 0, 두 번 반납 없음) |
| F2 | 들어오는 방향 번호 규칙이 A의 원래 INVITE를 바꿔, A에게 가는 1xx·200과 우리가 A에게 보내는 BYE의 From/To가 변환된 값이었다(RFC 3261 §8.2.6.2). b2b는 `ua.Call.Rewrite`로 사본을 바꾸고 응답과 A 대화는 원본을 쓴다. proxy는 위로 가는 응답의 From/To를 호출자가 보낸 값으로 되돌린다 | `b2b.TestNumbersInKeepCallerDialog` (변이 확인), `proxy.TestProxyNumbersKeepCallerParties` (변이 확인) |
| F3 | 다중 인터페이스 proxy에서 은닉을 켜면 안쪽 인터페이스의 Record-Route가 그대로 바깥으로 나갔고, 위로 가는 응답의 순서가 [바깥, 상류, 안쪽]이었다. 이제 안쪽 항목도 토큰에 넣고 응답은 [바깥, 안쪽, 상류] 순서다. 토큰을 풀 때 우리 안쪽 항목은 건너뛴다 | `proxy.TestHideMultiHomed` (변이 확인) |

### 2.3 등록 클라이언트

| ID | 내용 | 시험 |
|---|---|---|
| D2 (F4, F6) | 등록이 응답·시간 초과가 자기 트랜잭션의 것인지 대조하지 않았다. 갱신 중 flow가 끊기면 REGISTER 두 건이 동시에 나갔고(RFC 3261 §10.2), 옛 트랜잭션의 시간 초과가 새 등록을 `failed`로 되돌렸다. 이제 한 번에 한 건만 보내고 지난 트랜잭션의 응답과 끝은 무시한다 | `ua.TestRegisterOneAtATime` (변이 확인) |
| F5 | `Stop`이 `registered` 상태일 때만 Expires 0을 보냈다. 첫 REGISTER의 인증 재전송 중, 갱신 실패 뒤, flow 재등록 중에 내리면 레지스트라에 바인딩이 최대 Expires 동안 남았다(REG-020). 이제 2xx를 받은 적이 있거나 REGISTER가 진행 중이면, 그것이 끝난 뒤 Expires 0을 보낸다 | `ua.TestStopDuringChallenge` (변이 확인), `ua.TestTwoFlows` 보강 |
| V6 | 운영 중 등록이 잠깐 끊겨도 `/readyz`가 503이 되어, PBX 재시작 때 모든 노드가 한꺼번에 빠질 수 있었다. 이제 등록마다 첫 성공까지만 readiness에 넣고, 원인에 트렁크 이름을 붙인다(`registration pbx`). REG-019 문구를 고쳤다 | `ua.TestRegisteredOnce`, 스모크 `vbgw_register.py` |
| V7 | 등록 상태가 바뀌어도 로그가 없었다. 이제 `registration: registered`(expires), `registration: failed`(code, fails, retry_in), `registration: flow failed`를 트렁크 이름과 함께 남긴다 | 코드 경로 |

### 2.4 CDR

| ID | 내용 | 시험 |
|---|---|---|
| D1 (F8, V8) | `Close` 뒤에 `Emit`이 오면 닫힌 채널에 보내 panic했다(미디어 프로세스의 늦은 release 응답). 이제 닫힘을 잠금 아래에서 보고 버린 수(`cdr_dropped_total`)로 센다 | `cdr.TestEmitAfterClose` |
| V1 | 훅 전송이 한 번 실패하면 새 레코드가 오거나 배치가 찰 때까지 다시 보내지 않았다. 이제 같은 배치를 대기 뒤 바로 다시 보낸다. Close로 포기한 배치는 `HookDropped`로 센다(V14 일부) | `cdr.TestHookRetriesAlone` (변이 확인) |
| V2 | 디스크가 가득 차면 마지막 줄이 잘린 채 남고, 공간이 돌아온 뒤 첫 레코드가 그 뒤에 붙어 함께 깨졌다. `cdr_written_total`도 버퍼에 쓴 수를 세어 실제보다 많았다. 이제 파일을 다시 열 때 줄바꿈 없는 마지막 줄을 잘라 내고, 디스크에 flush된 뒤에만 센다 | `cdr.TestPartialLineCut` (변이 확인) |

### 2.5 미디어, TLS, 운영

| ID | 내용 | 시험 |
|---|---|---|
| D3 | 같은 ICE 자격의 re-INVITE(보류·재개, 세션 타이머)가 미디어 목적지를 SDP 주소로 되돌렸지만, ICE는 지명 경로를 유지했다. 그래서 호는 살아 있는데 소리가 없었다. 이제 지명 경로가 있으면 ICE 재시작 전까지 `SetRemote`가 목적지를 바꾸지 않는다 | `media.TestICEReinviteKeepsPath` |
| R3 | TLS 호의 Contact가 `sip:vbgw@host:5061`이었다. RFC 3263을 따르는 상대는 이 URI를 UDP로 풀어 BYE가 닿지 않았다. 이제 기본이 `sip:vbgw@host:5061;transport=tls`이고, `-tls-contact sips`면 `sips:` 형식이다(D-47 확정). TLS-019 문구를 고쳤다 | `tlsflag.TestContact`, `ua.TestSipsContact`, 스모크 `tls.py` |
| V3 | 다시 읽을 것이 없으면 SIGHUP에 vbgw, vbgw-media, sipproxy가 종료 코드 129로 끝났다(드레인, BYE, CDR 없음). 이제 세 실행 파일 모두 SIGHUP을 항상 받는다 | 스모크 `vbgw_config.py`(vbgw와 vbgw-media에 SIGHUP 뒤 살아 있음) |
| V4 | ws·wss 리스너에서 `sip_ws_pings_total`과 `sip_wss_pings_total`이 뜻이 다른 두 값으로 두 번씩 나왔다. 받은 Ping에 답한 수를 `<m>_pings_answered_total`로 바꿨다 | `transport.TestWSMetricsUnique` |
| V5 (S5) | 토큰 검사가 속도 제한보다 먼저라 틀린 토큰은 제한 없이 시도할 수 있었다. 이제 속도 제한이 먼저다 | `obs.TestAPILimitsAndAudit` 보강 |
| V9 | 문서의 hide key 교체 절차대로 하면 여러 노드에서 교체하는 동안 대화 안 요청이 403을 받았다. 세 단계 절차(옛·새 → 새·옛 → 옛 줄 삭제)로 고쳤다 | 문서(`operations-vbgw.md` 1-3장) |
| D6 | `architecture.md`에 M5 내용이 없었다. 패키지 그림, 구현 영역 표, 의존 규칙, M5 경계(5장)를 더했다 | 문서 |

### 2.6 같이 고친 P2

| ID | 내용 | 시험 |
|---|---|---|
| F7 | B 레그의 420·421을 A에게 그대로 보냈다(A는 아무 확장도 요구하지 않았다). 이제 500으로 바꾼다 | `b2b.TestAgentStatusMapping` 보강 |
| D7 (F10) | B 레그 INVITE를 다시 만들 때(401/407, 422)마다 번호 변환이 CDR `numbers`에 또 쌓였다. 이제 시도마다 덮어쓴다 | `b2b.TestCDRNumbersOnceAfterRetry` (변이 확인) |
| F13 | 프로파일이 `dtmf: info`인 트렁크에도 telephone-event를 제안해 숫자가 두 번 눌릴 수 있었다. 이제 그 트렁크의 레그에는 제안하지 않는다 | `b2b.TestInfoDTMF` 보강 |
| D12 | 첫 REGISTER 중 Stop — F5와 같이 고침 | `ua.TestStopDuringChallenge` |
| V19 일부 | 운영 문서: `-hide-topology` 설명, `-admin` 인증 설명, TLS 트렁크 지표 이름, **M4→M5 동작 변경 절(1-5장)**: `/drain` 토큰과 404, SIGHUP, `/readyz`, TLS Contact, WS 지표 | 문서 |

## 3. 남은 P2 (게이트 뒤 또는 M6)

호를 끊거나 보안 경계를 여는 것은 없다. 운영 편의, 방어 심화, 상호 운용 세부다.

| 묶음 | ID | 내용 |
|---|---|---|
| 보안 심화 | S4 | 브리지 relay가 원천 seq를 오프셋만 더해 쓰므로, 상대가 seq를 되돌리면 같은 SRTP 인덱스가 다시 쓰일 수 있다 |
| | S6 | 은닉 토큰에 대화(Call-ID, from-tag)와 만료가 묶여 있지 않다 |
| | S7 | ICE가 인증 안 된 Binding 요청에도 응답한다(작은 증폭) |
| | S8 | 루프백이 아닌 mctl은 평문에 SRTP 키와 ICE 비밀번호를 싣는다. 운영 문서에는 루프백·유닉스 소켓만 권한다 |
| | S9 | `-cdr-hook` 스킴 검사 없음(http에도 토큰), `/config`가 훅 URL의 userinfo를 가리지 않음(V20과 같음) |
| | S10 | 관리 API TLS가 CBC 스위트를 허용한다 |
| RFC 세부 | R6 | 맨 위 Record-Route가 sips일 때 Contact도 sips여야 하는 경우 등 sips 세부 |
| | R7 | Outbound 성공을 Supported가 아니라 `Require: outbound`로 판단해야 한다 |
| | R8 | STUN keepalive의 XOR-MAPPED 변화를 flow 실패로 보지 않는다 |
| | R9 | 재시도 대기 공식이 RFC 5626 §4.5의 base-time 구분과 다르다 |
| | R10 | STUN 420 검사 순서, MI 뒤 속성 처리 |
| | R11 | `a=ice-options:ice2` 없음 |
| | R12 | mTLS 클라이언트 인증서 EKU 요구, 첫 도메인만 사용 |
| 설계 | D8 | 선택 인터페이스를 타입 단언으로 찾고 없으면 조용히 기능이 줄어든다 |
| | D9 | depcheck가 vbgw를 금지 목록으로만 검사한다(srtp 같은 새 미디어 코드를 막지 못함) |
| | D10 | SIGHUP 구독이 패키지마다 흩어져 있다(`sbc`가 os/signal을 직접 씀). V3로 종료는 막았지만 한 곳으로 모으는 정리는 남았다 |
| | D11 | `OnAnswered`의 CDR 시도 기록 순서 |
| | D13 | SBC 엔진 잠금 하나를 모든 샤드가 INVITE마다 잡는다 |
| | D14 | WS 송신이 연결 맵을 선형으로 찾는다 |
| | D15 | `DELETE /calls/{id}`가 503을 줘도 호는 나중에 끊긴다 |
| | D16 | vbgw·sipproxy `main`이 gocyclo 상한에 가깝다 |
| 기능 | F9 (V15) | ~~SIGINT나 `-drain 0`이면 살아 있는 호에 BYE와 CDR이 없다~~ **12/04 고침**: BYE와 CDR(`cause=drain`)을 남긴다. 스모크 `vbgw_bot.py` |
| | F11 | B 레그 트렁크를 IP 대상에서만 찾는다(호스트 이름 대상은 들어온 트렁크 규칙을 받음) |
| | F12 | Replaces로 바뀐 A 레그의 INFO·관리 종료 |
| | F14 | 관리자 종료·드레인 거절 호의 CDR `sip_code` 0 |
| 운영 | V10 | ~~`-cdr-max-mb`·`-cdr-max-age` 0/음수, `-cdr-hook` 형식, `-admin` 주소 오타가 종료 코드 2 없이 통과~~ **12/04 고침**: 모두 종료 코드 2. `-tls-cert-warn`도. 스모크 `vbgw_config.py` |
| | V11 | 등록 이름이 겹치면 지표 시리즈 중복 |
| | V12 | 감사 로그 JSON에 `module` 키가 두 번 |
| | V13 | 다시 읽기 실패가 INFO 수준, 실패 카운터 이름·HELP |
| | V14 나머지 | Close의 "남은 레코드" 로그에 재시도 중 배치가 빠진다(이제 `HookDropped`로는 센다) |
| | V16 | 등록 해제가 드레인 시작이 아니라 끝난 뒤 |
| | V17 | `-instance-file` 상대 경로 기본값 |
| | V18 | vbgw-media에 `POST /reload` 없음, `-tls-ca` 다시 읽지 않음 |
| | V20 | 수집기가 4xx를 계속 주면 그 배치가 뒤 레코드를 막는다 |
| | V21 | 트렁크 0개 규칙도 다시 읽기에 성공한다 |
| | V22 | 분석기·랩 빈틈(`--echo-ips` 없음, `LAB_HIDE`만 줄 때, CDR 줄 수) |

## 4. 결정

- **D-47 (확정 2026-12-04) TLS 호의 Contact 형식**: 기본은 `sip:...;transport=tls`다. PBX와 캐리어 SBC와의 호환성을 앞에 둔 결정이다. `-tls-contact sips`면 `sips:` 형식(RFC 5630 권고)을 쓴다. `sips:` URI로 온 호에는 설정과 관계없이 `sips:` Contact를 쓴다. G-00 랩(TLS-026)에서 두 형식을 모두 확인한다.
- **REG-019 의미 변경**: `/readyz`가 첫 등록 성공까지만 기다리고 운영 중 실패에는 반응하지 않는다(서비스 검수 V6). 등록이 필수인 배치(등록 없이는 호가 오지 않는 PBX)에서는 이 동작으로 충분하다. 지표 경보(`vbgw_registered == 0`)를 운영 문서에 적었다.

## 5. 검증

- `gofmt`, `go vet`, golangci-lint(gocyclo 포함): 0건
- `go test -race ./...`: 통과
- 요구사항: 792/813 추적(`-skip` 21건은 실장비·랩 항목, 증거 12건)
- 문장 커버리지(라이브러리): 88.6 %
- 스모크 15종(CI와 같은 목록): 통과
