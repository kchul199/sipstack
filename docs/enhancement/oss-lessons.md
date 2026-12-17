# 오픈소스 스택에서 가져올 것 (FreeSWITCH, PJSIP, jambonz)

작성 2026-12-17, 같은 날 출처 대조. 상태: **초안, 사용자 검토 전**. 결정 제안은 `decisions.md`의 D-76(기준과 우선순위), D-77(v0.6.1 패치 후보)이다.

## 1. 목적과 방법

FreeSWITCH, PJSIP, jambonz는 첫 배포 뒤 오랫동안 운영 문제를 패치로 고쳐 왔다. 이 문서는 그 경험에서 sipstack에 넣을 것을 고른다. 두 갈래로 본다.

- **아키텍처**: 각 스택의 구조 가운데 콜봇 게이트웨이(D-66)에 맞는 것.
- **운영 교훈**: 현장에서 반복해 나온 문제 유형과 그 대응. 문제마다 sipstack 코드에 이미 있는지 확인했고, 근거 파일을 적었다.

**고르는 기준(D-76 제안)**: 콜봇 게이트웨이의 콜 인프라 쪽(PBX·SBC·트렁크)이나 Agent 쪽 품질에 쓰이는 것만 넣는다. 오픈소스 스택의 기능 폭(회의, 팩스, 범용 PBX, 여러 STT·TTS 업체)은 따라가지 않는다. 기능을 최대한 많이 넣으면 유지할 코드가 늘고, 사용자와 Claude 둘이 유지하는 지금 체제(`delivery-plan.md` 9장)로는 감당할 수 없다.

### 1.1 출처 대조 (2026-12-17)

처음 초안은 Claude가 아는 범위로 썼다. 같은 날 웹 검색으로 세 프로젝트의 공개 이력과 대조했다(조사 에이전트 셋, 읽기 전용).

| 프로젝트 | 본 것 |
| --- | --- |
| FreeSWITCH | GitHub 릴리스(`signalwire/freeswitch/releases`), 보안 공지 4쪽 전부(`signalwire/freeswitch/security/advisories`), 일부 이슈 |
| PJSIP | 보안 공지 12쪽 전부(`pjsip/pjproject/security/advisories`, 약 114건, 2021-03~2026-12). 릴리스 노트와 이슈 목록은 보지 않았다 |
| jambonz | 문서(`docs.jambonz.org`), 변경 기록(changelog), v11 발표 글, 커뮤니티 글 |

표기: **확인**은 조사자가 페이지를 직접 열어 본 것이다. **미확인**은 검색 결과로만 본 것이다. PJSIP 보안 공지 대부분은 목록의 제목으로 판단했다. 링크는 9장에 모았고, 본문에는 공지·이슈 번호만 적는다.

대조로 바뀐 것:
- 래칭을 3장(이미 있는 것)에서 4장 L20으로 옮겼다. FreeSWITCH가 같은 방식을 보안 공지로 고쳤다.
- L3에 "키 변경과 롤오버가 겹친 경우"를 더했다. sipstack 코드에서 같은 결함을 찾았다(L21).
- 새 유형 L20~L35를 더했다.
- 근거를 찾지 못한 항목은 4.5장에 따로 적었다. 근거가 없다고 필요 없는 것은 아니다. 공개 이력에 드러나지 않았을 뿐이다.

## 2. 아키텍처에서 가져올 것

| 출처 | 구조 | sipstack에 넣는 모양 | 넣을 곳 | 출처 대조 |
| --- | --- | --- | --- | --- |
| FreeSWITCH | **media bug**: 호의 오디오 흐름에 여러 기능(녹취, 오디오 포크, 분석)이 서로 모르게 붙는 갈고리 | `callbot`에 **미디어 탭**을 둔다. 녹취, Agent 오디오, 품질 분석, 프로젝트 자체 처리가 같은 탭 인터페이스로 오디오를 받는다. 탭마다 상한 있는 큐를 두고, 느린 탭은 그 탭만 버리고 센다 | M8 설계(L13) | 대조하지 않음 |
| FreeSWITCH | **채널 변수와 이벤트**: 호의 모든 상태가 이름 있는 값으로 남고, 이벤트로 밖에 나간다 | `callbot.Event`에 호 식별자, 트렁크, 장비 프로파일, 코덱, SRTP 여부, 종료 원인(SIP·Q.850)을 늘 싣는다. CDR과 같은 필드 이름을 쓴다 | M8 설계 | 대조하지 않음 |
| FreeSWITCH | **설정 다시 읽기**: 진행 중 호를 끊지 않고 설정을 바꾼다 | 있다. SIGHUP과 `POST /reload`로 규칙 파일, 키, 인증서를 다시 읽는다 | 유지 | 확인: 1.11.1(2026-05) "끊지 않는 인증서 다시 읽기" |
| FreeSWITCH | **호 복구(`sofia recover`)**: 노드가 죽은 뒤 다른 노드가 진행 중 호를 넘겨받는다 | 지금은 하지 않는다(D-19). 재시작 뒤 남은 대화에 BYE를 보내는 최소판을 검토한다(L18) | v1.x | 대조하지 않음 |
| PJSIP | **모듈 우선순위 사슬**: 송수신 SIP 메시지를 여러 모듈이 우선순위 순으로 보고 고친다 | **메시지 훅**: 트렁크별로 송수신 메시지를 고치는 지점을 Experimental로 연다(L14) | M9 확장 지점 | 대조하지 않음 |
| PJSIP | **저수준 API 위 고수준 API(pjsua)** | D-66의 세 층과 같은 방향이다. 고수준만으로 안 될 때 저수준을 쓸 수 있게 코어도 공개로 둔다 | 유지 | — |
| PJSIP | **group lock**: 여러 스레드가 대화·트랜잭션을 잠그는 구조 | sipstack은 샤드 고루틴 하나가 호를 맡아 잠금이 없다(`ua/dialog.go:4`). 프로젝트 콜백도 샤드 밖에서 부른다(D-71) | 유지 | 보안 공지는 없다. 설계 이슈 #1616·#1617(2013)과 Asterisk #2014(RTP 잠금과 ICE group lock의 교착)만 있다 |
| jambonz | **SBC와 기능 서버 분리**: 앞단 SBC가 등록, 스팸 차단, 인증, SIPREC 분기를 맡고, 뒤의 기능 서버가 앱과 호 상태를 맡는다. 고객 SBC 뒤에서도 돈다 | 배포 안내에 두 모양을 둔다. ① 고객 SBC나 Kamailio 뒤에 콜봇 노드 여러 대, ② 앞단이 없으면 `sipproxy`를 앞에 둔다. 진행 중 호는 옮기지 않는다(D-19) | M9 문서(B13) | 확인: jambonz 개요 문서, 착신 라우팅 문서(출발지 IP로 통신사 판별) |
| jambonz | **동사(verb) 방식의 앱 제어** | `callbot.Call`의 제어 메서드가 같은 모양이다. 새 동작은 작은 명령으로 더한다 | M8 설계 | 확인: `dial`, `config` 문서. 11.0.0(2026-07-08)에 `transfer` 동사 추가 |
| jambonz | **양방향 오디오 스트림과 끼어들기** | 있다. 봇 규격 v0.4의 `clear`, `mark` | 유지 | 확인: `listen` 문서의 `killAudio`, `mark`/`clearMarks`(결과 `playout`·`cleared`). 양방향은 0.9.0(2024-04)부터 |
| jambonz | **축소할 때 호 보호(드레인)** | 있다. 컨테이너 종료 유예 시간 예시를 안내에 더한다. **드레인 결함이 몇 달 동안 되풀이됐으므로 드레인만 따로 소크·장애 시험한다(L34)** | M9 문서, M8 시험 | 확인: 11.0.0, 11.1.5(2026-09), 2026-10-04, 11.1.7(2026-10)에 드레인 결함 수정 |
| jambonz | **Go 미디어 서버(mediajam)**: 11.0.0에서 FreeSWITCH를 SIP 스택 없는 Go 미디어 서버로 바꿨다. 4 vCPU에서 약 290 대 750 세션, 세션당 약 1 MB이고, 한계에서 FreeSWITCH는 호가 떨어지지만 mediajam은 평평하게 버틴다고 했다 | sipstack의 방향(Go, 한 프로세스, 미디어 직접 처리)을 뒷받침한다. M7 S3 비교 벤치마크에서 "한계에서 무너지지 않고 버티는가"도 본다 | M7 S3 | 확인: jambonz v11 발표 글(자기 측정 값) |

## 3. 운영 교훈: sipstack에 이미 있는 것

현장에서 반복해 나온 문제 가운데 지금 코드가 이미 다루는 것이다. 고칠 것은 없고, 상호 운용 매트릭스(M9)의 시험 항목으로 남긴다.

| 문제 유형 | sipstack | 근거 | 출처 대조 |
| --- | --- | --- | --- |
| RTP 손실 구간의 끊김 | 지터 버퍼의 손실 은닉(PLC) | `media/jitter.go:20`(JIT-005) | 대조하지 않음 |
| 호 중간에 SSRC가 바뀐다 | 지터 버퍼가 새 SSRC로 다시 시작 | `media/jitter.go:104` | PJSIP·FreeSWITCH에는 없다. Asterisk chan_pjsip #1324(SSRC가 바뀐 뒤 브리지가 전달을 멈춤), #1535 |
| RTP 타임스탬프가 크게 뛴다 | 녹취에서 10초까지 무음으로 채움 | `media/record.go:36` | FreeSWITCH #963(2020): 시퀀스 공백 없이 타임스탬프만 뛰어 수신 측이 DTX로 판단 |
| 장시간 호의 SRTP 롤오버 | 롤오버 단위 시험. **키 변경과 겹치는 경우는 결함이 있다(L21)** | `srtp/srtp_test.go:136` | libsrtp #29(65535→0에서 단방향 소리), #307. rtpengine #917(약 35분 뒤 단방향), #2234 |
| 컴포트 노이즈(CN) 패킷 | 세고 재생하지 않음 | `media/session.go:163` | 근거 없음 |
| UDP로 보내기에 큰 SIP 메시지 | 1,300바이트를 넘으면 TCP | `transport/select.go:14` | 관련: PJSIP GHSA-ww8p-jxp4-x759(4.5장 아래 L27) |
| 오디오 외의 m= 줄(비디오 제안) | 포트 0으로 거절 | `sdp/oan.go:222` | 근거 없음. 관련 L23 |
| TCP·TLS 연결이 말없이 끊긴다 | 연결 유지(keepalive) | `transport/keepalive.go` | 근거 없음 |
| 인증서 만료 | 다시 읽기와 만료 경고 | `internal/certs` | FreeSWITCH 1.11.1 |
| 과부하 | 출발지 속도 제한, 503, 대화 안 요청 예약분 | `transaction/ratelimit.go`, D-1 | FreeSWITCH GHSA-jvpq-23v4-gp3m(CVE-2021-41145, 1.10.7): 인증 없는 SIP 폭주로 메모리가 늘어 프로세스가 죽음 |
| 계정 비밀번호 대입 | 계정별 실패 횟수 제한 | `auth/server.go:31` | FreeSWITCH에는 내장 제한이 없다 |
| 망 구조 노출 | 토폴로지 은닉 | `sbc/hide.go` | 근거 없음 |
| 상대가 응답하지 않는 B 레그 | 링 시간 제한, 408 | `b2b/bleg.go:229`(B2B-015) | jambonz `dial` 기본 60초 |
| 수신 RTP가 끊긴 호 | 수신 무음 시간 제한 | `bot.Options.RxTimeout` | 근거 없음 |
| DNS 응답 위조 | 응답 ID와 질문을 대조 | `resolve/client.go:154` | PJSIP GHSA-pvmg-ph43-54r2(2026-08), GHSA-85f4-2m6p-ffxf. 출발지 주소 대조는 확인 필요 |
| CSeq가 2^31-1보다 크다 | uint32로 읽고 쓴다 | `syntax/values.go:386` | FreeSWITCH 1.10.12 "CSeq bigger than 2^31-1" 수정 |
| 423 Interval Too Brief 반복 | Min-Expires로 다시 요청, 늘어나는 대기 | `ua/register.go:317` | PJSIP GHSA-8jmc-vhp9-v9c9(무한 재시도). 재시도 상한은 시험으로 확인한다 |
| 로그에 비밀값·번호 | 마스킹 기본값 | `obs/mask.go` | jambonz가 11.0.0~11.1.7에 걸쳐 등록 비밀번호, DTMF 숫자, WebSocket 자격 증명 마스킹을 차례로 고쳤다 |
| 파서의 메모리 오류 | Go라 메모리 오류 대신 패닉이 난다. 퍼저 25개를 야간에 돌린다 | `*_test.go`의 `Fuzz*` | **강하게 확인.** PJSIP 보안 공지의 큰 몫이 SIP(GHSA-277r-3q2j-mxcw 등), multipart, SDP(GHSA-m9g3-jcj8-qjfm `a=crypto` 스택 넘침 등), STUN, RTP·RTCP, DNS 파서 결함이다. FreeSWITCH도 같다(GHSA-6368-jw63-r8g2, GHSA-fvjx-g9x8-3xqh 등). **2026-11~12 PJSIP 공지의 다수는 메모리 손상이 아니라 assert·NULL 참조로 프로세스가 죽는 것이다. Go의 패닉과 같은 유형이라, 패닉 격리(L5)와 퍼저가 이 몫을 맡아야 한다** |

## 4. 운영 교훈: 새로 넣을 것

### 4.1 P0 — 첫 프로젝트 전에 (M7~M8)

| 번호 | 문제 유형 | sipstack 지금 | 할 일 | 넣을 곳 | 공수 | 출처 |
| --- | --- | --- | --- | --- | --- | --- |
| L1 | 끝나지 않는 호: BYE를 잃거나 Agent가 멈춰 호가 몇 시간 남는다 | 최대 통화 시간이 없다 | `callbot.Config`와 트렁크 규칙에 최대 통화 시간. 넘으면 작별 안내 뒤 BYE, CDR 원인 `max_duration`, 지표 | M8 | 0.5 | jambonz `dial` `timeLimit`, 11.1.5에서 이 타이머가 지워지는 결함 수정 |
| L2 | 죽은 트렁크로 계속 호를 보낸다 | DNS SRV 대체만 있다. 트렁크에 목적지 목록, 생존 확인, 상태가 없다 | 목적지 여러 개와 순서·가중치, OPTIONS 생존 확인(주기에 무작위 흔들림, 실패·복구 횟수), 408·503·시간 초과 때 다음 목적지, `Retry-After` 동안 제외, 상태 지표 | M8 | 2 | FreeSWITCH 1.10.10 "OPTIONS 주기 무작위화", 1.11.1 바쁠 때 503 응답 수정. jambonz 0.9.0 게이트웨이별 OPTIONS와 차단된 게이트웨이 확인(실패 시 라우팅에서 빼는지는 미확인) |
| L3 | 20분 넘는 호에서만 나는 결함: SRTP 롤오버(약 21.8분), 세션 타이머 갱신 | 단위 시험만 있다. 소크 통화 시간은 120초다 | 소크에 SRTP를 켠 60분 호. 그 안에서 ① 롤오버 뒤 **re-INVITE로 키 변경**(L21), ② 세션 타이머 갱신(양쪽 refresher), ③ 보류·해제를 일으킨다. 랩 매트릭스에 "1시간 이상 호" 칸 | M7 S3 | 0.5 | FreeSWITCH #3264(2026-11, 키 변경 + 롤오버 뒤 소리 끊김, 약 21.9분 뒤 100 %), #2199(세션 타이머 re-INVITE 무응답). PJSIP GHSA-4qg8-cch8-j6p6(응답 없는 호 45초 뒤 프로세스 종료), GHSA-cpx5-rvgv-rjg9, GHSA-fpqm-8fpf-p73h. jambonz 커뮤니티 글(2026-06, `timeLimit` 3시간인데 약 45분에 BYE, 세션 타이머 의심), 2026-10-04 422 re-INVITE와 40초 넘게 울린 호의 소리 끊김 수정 |
| L4 | 끝난 호의 포트를 바로 다시 주면 앞 호 상대가 늦게 보낸 RTP가 새 호로 들어간다 | 해제 즉시 다시 준다(`media/session.go:80`) | 해제한 포트를 기본 5초 쉬게 하고 가장 오래 쉰 포트부터 준다 | M8 | 0.5 | 직접 근거 없음. L20(래칭)과 겹치면 늦은 RTP에 래칭될 수 있다 |
| L5 | 미디어 처리의 패닉이 프로세스를 죽인다 | `recover`가 전송·트랜잭션·샤드에만 있다 | D-71(`delivery-plan.md` 4.4) | M8 | (B4) | 3장 마지막 행의 PJSIP assert 계열 |
| **L20** | **래칭 주입(RTP Bleed)**: SDP에 없는 주소에서 먼저 온 패킷에 래칭된다 | `media/session.go:607`은 처음 온 유효 패킷의 출발지로 바꾼다. SDP 주소에서 온 패킷을 우선하지 않는다. 평문 RTP에서 남이 끼어들 수 있다. SRTP에서는 인증에 실패한 패킷으로는 래칭되지 않지만, 출발지 검사가 복호 뒤에 있어(`:583`) 폭주 패킷도 복호 비용을 쓴다 | ① SDP 주소에서 패킷이 오면 래칭하지 않는다. ② 래칭 대기 창(예: 첫 500 ms 동안 SDP 주소 우선). ③ 래칭 뒤에는 출발지 검사를 SRTP 복호 앞으로. ④ 다른 출발지 패킷 수를 지표로 | **v0.6.1(D-77)** | 1 | FreeSWITCH GHSA-cw2f-3w8g-4x9q(Critical, 1.11.2, 2026-11): 다른 출발지 패킷을 세다가 기준을 넘긴 패킷의 출발지로 래칭. GHSA-w9xc-63w2-7q4x(High, 1.11.2): 출발지 검사가 SRTP 처리 뒤라 폭주로 단방향 소리 |
| **L21** | **SRTP 키 변경 뒤 롤오버 카운터가 0으로 돌아간다** | 상대가 re-INVITE로 새 키를 주면 `media/srtp.go`의 `SetSRTP`가 수신 컨텍스트를 새로 만들고, 새 컨텍스트는 카운터 0에서 시작한다. 상대가 SSRC를 유지한 채 이미 시퀀스가 한 바퀴 돌았다면 이후 패킷이 모두 인증에 실패한다 | 같은 SSRC로 키만 바뀌면 이전 컨텍스트의 패킷 인덱스(롤오버 카운터와 마지막 시퀀스)를 새 컨텍스트로 넘긴다. SSRC가 바뀌면 0에서 시작한다. 시험: 시퀀스 65,536개를 지난 뒤 키 변경, 이후 복호 성공. 우리 송신 쪽(SRT-026 키 갱신)도 같은 규칙인지 본다 | **v0.6.1(D-77)** | 1 | FreeSWITCH #3264(같은 장애), rtpengine #2234(보류 re-INVITE의 새 키, 해제 뒤 단방향 소리) |

### 4.2 P1 — 장비 다양성과 운영 (M8~M9)

| 번호 | 문제 유형 | sipstack 지금 | 할 일 | 넣을 곳 | 공수 | 출처 |
| --- | --- | --- | --- | --- | --- | --- |
| L6 | DTMF를 소리로 보내는 장비 | 없다 | 프로파일 `dtmf: inband`. Goertzel 감지기와 시험 벡터(ITU-T Q.24). 감지 지연(약 0.5초) 동안 RFC 4733과 겹쳐 중복되지 않게 한다 | M9 | 1.5 | FreeSWITCH #2560(인밴드와 RFC 2833 중복, 미확인) |
| L7 | DTMF 패킷 폭주 | 끝 패킷 재전송은 처리. 상한 없음. 랩에서 초당 약 1,500패킷을 봤다 | 레그별 DTMF 이벤트 속도 상한 | M9 | 0.5 | 근거 없음(sipstack 랩 관찰) |
| L8 | SIP 스캐너, 계정 대입, 과금 사기 | 계정별 실패 제한, 고정 차단 목록 | 출발지별 실패 점수와 시간 제한 차단, 상한 있는 표, 관리 API로 해제 | M9 | 1 | jambonz 개요의 "APIBan 스팸 보호"(방식 미확인) |
| L9 | 현장 장애 분석에 Homer가 표준처럼 쓰인다 | 마스킹 덤프만 있다 | HEP v3 송신(마스킹 적용, 기본 꺼짐) | M9 | 1.5 | jambonz가 heplify-server와 호별 pcap 받기를 제공. 2026-10-04 HOMER 연결 누수 수정(30초 시간 제한) |
| L10 | 한 호만 자세히 보고 싶다 | 로그 수준은 프로세스 단위 | 관리 API로 조건과 시간(최대 30분)을 주면 그 호의 모든 레그를 자세히 남긴다 | M9 | 1 | jambonz 2026-10-04 "디버그 로그를 호의 모든 레그에" |
| L11 | "소리가 안 좋다" 민원에 근거가 없다 | CDR에 손실률·지터 | R값과 MOS 추정(G.107 단순형) | M9 | 0.5 | 근거 없음 |
| L12 | 보안 수정이 쓰는 곳에 늦게 닿는다 | D-74 제안 | D-74에 보안 공지 절차: 비공개 접수, 수정 판, 사용처 통지, 릴리스 노트 보안 장 | M9 | 0.5 | PJSIP는 GHSA를 쓰고 2.18.x 갈래에 고친다. jambonz는 릴리스 노트에만 적는다 |
| L13 | 녹취, Agent, 분석이 오디오를 서로 다르게 가져간다 | 녹취와 봇이 각자 경로 | 미디어 탭(2장) | M8 | 1 | 대조하지 않음 |
| L14 | 프로파일로 안 풀리는 장비 차이 | 헤더 허용·삭제와 번호 규칙만 | 메시지 훅(2장, Experimental) | M9 | 1 | 대조하지 않음 |
| L15 | 현장 메시지가 파서를 깬다 | 퍼저 25개, 시작 자료는 RFC 벡터 위주 | 현장·랩 덤프(마스킹)로 퍼저 시작 자료를 모으는 절차 | M9 | 0.5 | 3장 마지막 행의 파서 공지들 |
| L22 | **Agent 연결이 죽었는데 호가 남는다** | 봇 연결이 끊기면 정책(VBG-010)이 있다. 연결 시도 재시도 예산은 확인 필요 | 끊김 뒤 호 정리 규칙을 `callbot`에서 정하고 시험한다. 연결 실패 재시도에 상한 | M8 | 0.5 | jambonz 11.1.5 "죽은 WebSocket 앱 연결이 호 세션을 새게 함" 수정, 연결 재시도 예산 추가 |
| L23 | **re-offer에서 m= 줄 종류·순서가 바뀐다**: 이전 오디오 송신이 멈추지 않아 보류·음소거가 듣지 않는다 | 확인 필요 | re-INVITE·UPDATE로 m= 순서를 바꾸고 보류했을 때 송신이 멈추는지 시험 | M8 | 0.5 | PJSIP GHSA-g8g6-3xpj-g6qv(High) |
| L24 | **SDP 이상값**: 같은 동적 PT를 두 코덱에, 같은 코덱을 다른 fmtp로 여러 번, `c=` 없는 m= 줄, 아주 큰 ptime | `ptime`은 양수만 검사하고 상한이 없다(`sdp/parse.go:319`). 수신 패킷은 960샘플로 자른다(`media/session.go:653`) | 코덱 목록 상한과 중복 제거, PT 중복 거절, ptime 상한(예: 120 ms), 퍼저 시작 자료에 추가. G.722 경로에서 특히 본다 | M8 | 0.5 | PJSIP GHSA-8vwv-m33j-pqx9, GHSA-966q-2r4w-549m, GHSA-87q4-47rc-6mv3, ptime 넘침 GHSA-f33g-8hjq-62xr·GHSA-9w8r-6vjq-cjwv(G.722). FreeSWITCH GHSA-gjj5-79p2-9g3q(re-offer 코덱 중복 넘침) |
| L25 | **전환 대상 주입**: Refer-To나 전환 대상 URI에 헤더를 끼워 넣는다 | `ua/refer.go:131`은 대상 URI를 그대로 쓴다. 봇이 준 `transfer.target`의 검사 범위는 확인 필요 | 봇·프로젝트가 준 대상 URI에서 URI 헤더(`?`)와 위험 매개변수를 거절하거나 허용 목록으로만 통과 | M8 | 0.5 | PJSIP GHSA-7c5m-w2r6-wgww, GHSA-p9gm-7445-jcph. FreeSWITCH GHSA-xjxm-9qx6-w3fj(REFER 대상으로 명령 실행), 1.11.4 |
| L26 | **트렁크 비밀번호 해시 유출**: 트렁크가 아닌 상대가 보낸 401·407에도 트렁크 자격 증명으로 답한다 | `ua/uacauth.go`가 realm만 보는지, 요청을 보낸 목적지도 보는지 확인 필요 | 도전에 답하는 것은 그 트렁크 목적지로 보낸 요청의 응답일 때만 | **v0.6.1 후보(확인 뒤)** | 0.5 | FreeSWITCH GHSA-3v3f-99mv-qvj4(CVE-2021-41158) |
| L27 | **TCP 스트림 메시지 경계**: 너무 큰 메시지나 Content-Length가 틀린 메시지를 버린 뒤 남은 바이트를 새 메시지로 읽는다. 공유 트렁크 연결에서 인증·필터 우회 | 확인 필요 | 경계를 잃으면 그 연결을 닫는다. 시험 추가 | M8 | 0.5 | PJSIP GHSA-ww8p-jxp4-x759 |
| L28 | **확인 안 된 출발지 패킷으로 호를 끊는다**: SRTP 실패나 DTLS ClientHello가 호 종료·재협상을 일으킨다 | SRTP 실패로 호를 끊지는 않는다. DTLS는 확인 필요 | 래칭 전·다른 출발지의 SRTP 실패와 DTLS 패킷은 세기만 하고 상태를 바꾸지 않는다 | M8 | 0.5 | FreeSWITCH GHSA-jh42-prph-gp36(SRTP 실패 100개로 호 종료), GHSA-39gv-hq72-j6m6(DTLS ClientHello) |
| L29 | **필요 없는 메서드를 인증 없이 받는다** | 모르는 메서드는 405·501(`ua/server.go:519`) | 콜봇 게이트웨이가 받는 메서드를 허용 목록으로 좁히는 설정. 트렁크 밖 출발지의 대화 밖 요청 거절 | M9 | 0.5 | FreeSWITCH GHSA-mjcm-q9h8-9xv3(MESSAGE), GHSA-mg63-h38w-8p9p(Critical, MESSAGE로 API 접근) |
| L30 | **SRTP·SIPS 내려가기**: re-INVITE나 SRTP 재시작에서 평문으로 떨어지거나, 대상 갱신에서 SIPS가 빠진다 | SRTP `required` 정책, TLS 대화 안 내려가기 금지(`ua/hop.go:119`) | 대화 중 re-offer로 평문이 되는지, Contact가 sip:로 바뀌는지 시험 | M8 | 0.5 | PJSIP GHSA-wx5m-cj97-4wwg(CVE-2022-39269), GHSA-6665-64vx-c2h2, GHSA-vcvv-w84c-pfqq |
| L31 | **TLS 인증서 검사 빈틈**: 재개된 세션, SAN의 NUL, SAN이 있는데 CN 사용, 호스트 이름 확인 없이 연결 재사용 | Go `crypto/tls`와 RFC 5922 검사(`transport`) | 연결 재사용 때 호스트 이름 대조를 시험으로 확인 | M8 | 0.25 | PJSIP GHSA-r4p6-jm9h-hrf6, GHSA-382p-87mh-r3q8, GHSA-wm98-82v7-vjw2, GHSA-8hcp-hm38-mfph |
| L32 | **위조 STUN 응답** | 들어오는 점검은 MESSAGE-INTEGRITY를 요구(`media/ice.go:116`). 우리가 보낸 요청의 응답 검사는 확인 필요 | 응답의 트랜잭션 ID, 출발지, MESSAGE-INTEGRITY 대조 | M8 | 0.25 | PJSIP GHSA-893w-fmvw-qvg7 |
| L33 | **닫는 중 경합**: 패킷이 흐르는 동안 세션·연결·Agent WebSocket을 닫는다 | Go라 메모리 손상은 없지만 패닉·누수는 날 수 있다 | 패킷 흐름 중 해제, Agent 송신 중 닫기, 수신 중 파괴 시험(race 시험) | M8 | 0.5 | PJSIP GHSA-f76w-fh7c-pc66, GHSA-q58m-rgfj-cfx4. **PJSIP의 새 AI 미디어 포트(WebSocket) 공지 GHSA-r8j6-83pj-8rj9, GHSA-6p73-78rw-3vgj(2026-12)는 sipstack 봇 레그와 같은 구조다** |
| L34 | **자원 누수와 카운터 어긋남**: 전환·포기된 발신 호에서 호 수가 줄지 않거나, 미디어 세션·DTMF 소켓이 샌다 | 소크 판정 SOK-006(부하 뒤 0) | 전환, 발신 포기, Agent 끊김, 드레인을 섞은 시나리오에서 모든 계수가 0으로 돌아오는지. 드레인만의 장애 시험 | M8 | 0.5 | jambonz 11.0.0(전환·포기 호의 SBC 호 수), 2026-10-04(rtpengine 세션, DTMF 소켓 누수), 드레인 수정 4회 |
| L35 | **Agent가 느릴 때 침묵**: Agent가 답하지 않으면 발신자는 무음을 듣는다 | 없다 | Agent 무응답 시간 제한과 안내(작별 안내 재사용) 또는 정책. 응답 지표(B9)와 함께 | M8 | 0.5 | jambonz 0.9.0 채움 오디오(filler), 11.1.7 도구 호출 시간 제한(기본 20초)과 `noResponseMaxPrompts` |

### 4.3 사용자 답에 따라 (Q)

| 번호 | 문제 유형 | 판단에 필요한 것 | 공수 | 출처 |
| --- | --- | --- | --- | --- |
| L16 | 발신 콜봇이 응답기에 붙는다 | 발신이 첫 프로젝트에 드는지, 사내 Agent 플랫폼이 감지하는지(Q1) | 0 또는 3 | jambonz AMD는 STT 기반(인사말 단어 수, 음성 사서함 문구, 삐 소리)이다. 표준 라이브러리 게이트웨이보다 Agent 쪽에 맞다. 게이트웨이는 삐 소리 감지 정도만 검토한다 |
| L17 | 회선 에코·잡음으로 Agent가 잘못 끼어든다 | 사내 플랫폼이 에코 제거·잡음 처리를 하는지(Q1) | 0 또는 2 | jambonz 11.1.7 잡음 끼어들기 복구 설정, 11.0.0 잡음 제거(Krisp, RNNoise), 0.9.0 끼어들기 고착 수정 |
| L18 | 노드가 죽은 뒤 유령 호 | 가용성 요구 | 2~3 (v1.x) | 근거 없음 |
| L19 | G.729, AMR-WB, opus만 내는 장비 | 첫 기종(Q2) | 기종에 따라 | jambonz mediajam도 PCMU, PCMA, Opus, G.722만 지원 |
| L36 | SIPREC 녹취 연동 | 고객사 녹취 요구 | 3~5 | jambonz `record` 명령(시작·중지·일시 정지), SIPREC 서버, 11.1.5 노드 이동 중 SIPREC 유지 |
| L37 | 카드 번호 입력 때 미디어 경로에서 빠지기(PCI), 녹취 거부 | 결제·개인정보 요구 | 1~2 | jambonz `dial` `exitMediaPath`, 2026-10-04 계정별 녹음 거부 |
| L38 | 보류·해제와 대화 안 요청(INFO, NOTIFY, REFER)을 프로젝트에 이벤트로 | 시나리오 요구 | 0.5 | jambonz 11.1.7 `sipRequestWithinDialogHook`. `callbot.Event` 설계에 넣는다 |

### 4.4 넣지 않는 것

| 오픈소스 기능 | 넣지 않는 이유 |
| --- | --- |
| 회의, 팩스(T.38), 음성 사서함, 범용 PBX 기능 | 콜봇 게이트웨이에 쓰이지 않는다(D-66) |
| 여러 STT·TTS·LLM 업체 연동(jambonz) | Agent 플랫폼은 사내 하나다(D-66) |
| 노드 간 공유 상태 저장소(jambonz의 Redis) | 외부 의존 금지 원칙. jambonz에서 Redis가 호 상태를 가진다는 것은 확인했지만, 장애 때 넘겨받는 역할은 확인하지 못했다 |
| 스크립트 언어로 호 제어 | 프로젝트는 Go로 쓴다(D-66) |
| OpenTelemetry 추적 | 외부 모듈이 필요하다. HEP(L9)와 호 단위 추적(L10)으로 대신한다 |
| 알림 폭주 제한(jambonz 2026-10-04, 알림 종류별 시간당 1회) | sipstack은 알림을 보내지 않고 지표만 낸다. 알림은 운영 쪽 도구가 맡는다 |

### 4.5 공개 이력에서 근거를 찾지 못한 것

L4(포트 쉬기), L7(DTMF 폭주), L11(MOS), L13(미디어 탭), L14(메시지 훅), L18(유령 호). 이 항목은 sipstack 랩 관찰(L7)이나 설계 판단으로 넣은 것이다. 우선순위는 그대로 두되, M8·M9 계획 때 다시 본다.

## 5. 일정 영향

| 묶음 | 공수 | 판 |
| --- | --- | --- |
| v0.6.1 패치(L20, L21, 확인 뒤 L26) | 2~2.5일 | M7 S1 전 (D-77) |
| P0 나머지(L1~L4) | 3.5일 | M7 S3(L3), M8(L1, L2, L4) |
| P1(L6~L15, L22~L35) | 약 16.5일 | M8(L13, L22~L28, L30~L35), M9(나머지) |
| Q(L16~L19, L36~L38) | 0~15일 | 답을 받은 뒤 |

`delivery-plan.md` 10장의 합계 약 38~45일에 이 문서의 v0.6.1, P0, P1 약 22.5일이 더해져 **약 60~68일**이 된다. 출처 대조 전 초안(51~58일)보다 늘었다. 늘어난 것의 대부분은 보안 공지에서 나온 시험 항목(L23~L33)이고 항목당 0.25~0.5일이다. 일정이 빠듯하면 L9(HEP), L10(호 단위 추적), L15(퍼저 자료)를 v1.x로 미룰 수 있다(약 3일).

## 6. 오픈소스와 비교해 지킬 sipstack의 장점

- **잠금 없는 샤드 모델**: PJSIP의 group lock 같은 교착 문제 계열이 구조적으로 없다.
- **메모리 안전성**: PJSIP·FreeSWITCH 보안 공지의 큰 몫인 메모리 손상이 생기지 않는다. 다만 assert·NULL 참조에 해당하는 패닉은 생길 수 있으므로 패닉 격리(L5)와 퍼저를 빈틈없이 한다.
- **모든 큐·표에 상한**: 새로 넣는 표(트렁크 상태, 차단 목록, 쉬는 포트, 추적 조건)도 상한을 두고 넘치면 센다.
- **개인정보 마스킹 기본값**: jambonz는 마스킹 빈틈을 여러 판에 걸쳐 고쳤다. sipstack은 HEP와 호 단위 추적도 같은 마스킹을 거친다.
- **Go 미디어 처리**: jambonz가 11.0.0에서 FreeSWITCH를 Go 미디어 서버로 바꾼 것은 sipstack과 같은 방향이다.

## 7. 요구사항으로 옮기는 방법

마일스톤 계획을 쓸 때 L 번호를 요구사항 ID로 옮긴다. 근거 칸에 "oss-lessons L2"와 출처 공지 번호를 적는다. L3은 M7 S3 소크 절차에 바로 넣는다. L20, L21은 v0.6.1 요구사항(기존 접두어 RTP, SRT)으로 넣는다.

## 8. 시험 방법

- L1, L2, L4, L7, L8, L22, L25, L27~L29: 단위·루프백 시험. L2는 `sipsim`으로 트렁크 하나를 멈추고 넘어가는지, 복구 뒤 돌아오는지 본다.
- L3: Linux 소크의 60분 호(SRTP 켬). 롤오버를 지난 뒤 키 변경, 세션 타이머 갱신, 보류·해제를 일으키고 손실 0, 복호 실패 0.
- L20: SDP 주소와 다른 주소에서 먼저 보낸 패킷에 래칭하지 않는지. 래칭 뒤 다른 출발지 폭주 중에도 진짜 상대의 소리가 끊기지 않는지.
- L21: 시퀀스 65,536개 뒤 같은 SSRC로 키 변경, 이후 복호 성공. 변이 확인(인덱스 넘기기를 지우면 시험 실패).
- L23, L24, L30: SDP 시험 자료와 퍼저 시작 자료.
- L33, L34: race 시험과 소크 계수 판정.
- L6: Q.24 기준 신호로 감지율과 음성 위 오감지.
- L9: 표준 HEP 수집기로 랩 확인(시험 도구라 D-22 예외).
- L11: 손실·지터를 넣은 루프백에서 G.107 표 값과 대조.

## 9. 출처

| 항목 | 링크 |
| --- | --- |
| FreeSWITCH 릴리스 | https://github.com/signalwire/freeswitch/releases |
| FreeSWITCH 보안 공지 | https://github.com/signalwire/freeswitch/security/advisories (번호: `…/advisories/GHSA-…`) |
| FreeSWITCH 이슈 | https://github.com/signalwire/freeswitch/issues/3264 , /963 , /2199 , /2560(미확인) |
| PJSIP 보안 공지 | https://github.com/pjsip/pjproject/security/advisories (12쪽) |
| PJSIP 설계 이슈 | https://github.com/pjsip/pjproject/issues/1616 , /1617 |
| Asterisk | https://github.com/asterisk/asterisk/issues/1324 , /1535 , /2014 |
| libsrtp | https://github.com/cisco/libsrtp/issues/29 , /307 |
| rtpengine | https://github.com/sipwise/rtpengine/issues/917 , /2234 |
| jambonz 개요·라우팅 | https://docs.jambonz.org/guides/get-started/jambonz-overview , https://docs.jambonz.org/guides/using-the-jambonz-portal/advanced-concepts/inbound-call-routing |
| jambonz 동사 | https://docs.jambonz.org/verbs/verbs/listen , /dial , /config |
| jambonz 기능 | https://docs.jambonz.org/guides/features/answering-machine-detection , /call-recording , /siprec-server |
| jambonz 변경 기록 | https://docs.jambonz.org/changelog/2024/4/20 , /2026/7/8 , /2026/9/24 , /2026/10/4 , /2026/10/19 |
| jambonz v11 | https://jambonz.org/blog/jambonz-v11-release |
| jambonz 커뮤니티 | https://community.jambonz.org/t/b2bua-timeout-feature-server-bye-after-45-minutes-despite-timelimit-10800/30 |

다음 대조(필요하면): PJSIP 릴리스 노트와 이슈 목록(보안 공지 밖의 일반 결함), FreeSWITCH 이슈 목록의 미확인 항목.
