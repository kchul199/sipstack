# M5 진행 계획 (초안)

작성 2026-12-02. M4 게이트 통과(`m4-gate.md` 5장)와 검수 P2 마무리(D-38, `review-m4.md` 3장) 직후 작성했다. 범위는 요구사항 6장(`requirements/later.md`)의 M5 행 네 개다: ① TLS, WebSocket, SRTP, DTLS-SRTP, ICE ② SBC 정책, CDR, 관리 API, 벤더 호환 프로파일 ③ TLS 세부 ④ Outbound. 여기에 M4에서 넘어온 항목을 더하고, **콜봇 VBGW를 사설망 밖에 둘 수 있게 하는 순서**로 우선순위를 매겼다.

**이 문서는 초안이다.** 8장의 결정(D-39~D-43 제안)이 나야 범위와 일정이 확정된다. 특히 DTLS를 어떻게 얻을지(D-40)가 일정을 가장 크게 바꾼다.

이전 기록: `m4-plan.md`, `m4-sprints.md`, `m4-gate.md`, `review-m4.md`. 구조는 `architecture.md`. 결정은 `decisions.md`.

## 1. 목표

**M5가 끝나면 VBGW와 스택이 암호화된 구간과 신뢰할 수 없는 구간(인터넷, 다른 회사 망)에 놓일 수 있어야 한다.** 구체적으로는 다음 다섯 가지다.

1. SIP가 TLS(SIPS 포함)로 오가고, 상대 인증서를 도메인으로 확인한다(RFC 5246·8446, 5922, 5630).
2. 봇 엔진 연결이 wss와 gRPC over TLS로 간다(D-23에서 M5로 넘긴 것).
3. 미디어가 SRTP로 암호화된다. 트렁크·SBC 쪽은 SDES(RFC 4568), WebRTC 쪽은 DTLS-SRTP(RFC 5763, 5764)다.
4. WebRTC 단말이 SIP over WebSocket(RFC 7118)과 ICE로 붙는다(웹 상담·브라우저 발신).
5. 신뢰 경계에 SBC 정책(수용 제어, 헤더 정규화, 번호 변환, 토폴로지 은닉)과 CDR이 있다.

M5를 마치면 24시간 소크(D-35, SOK-001~008)와 장소 결정(D-26)을 한다.

## 2. 범위와 우선순위

| 우선 | 묶음 | 접두어 | 예상 건수 | 이유 |
| --- | --- | --- | --- | --- |
| P0 | SIP over TLS: 수신·발신, 연결 재사용, SIPS URI 규칙, SAN 도메인 대조, 1.2·1.3만, 재협상·0-RTT 불허, 스위트 허용 목록, 인증서 교체(재시작 없이) | TLS | 약 18 | 모든 외부 구간의 전제. 표준 라이브러리 `crypto/tls`로 된다 |
| P0 | 봇 엔진 TLS: wss(RFC 6455 §4.1 TLS), gRPC over TLS(h2, ALPN), 서버 인증서 확인, 선택적 클라이언트 인증서 | VBG(추가) | 약 6 | D-23. 봇 엔진이 다른 망에 있을 때 |
| P0 | SRTP·SRTCP(RFC 3711): AES_CM_128_HMAC_SHA1_80/32, 재생 공격 창, ROC 추적, 키 수명. SDES 협상(RFC 4568 `a=crypto`) | SRT | 약 16 | 트렁크·SBC 구간 미디어 암호화. 표준 라이브러리(`crypto/aes`, `crypto/hmac`)로 된다 |
| P1 | SBC 정책 단계: 수용 제어(출발지·호 수·속도), 헤더 정규화와 제거 목록, 번호 변환 규칙(E.164), 토폴로지 은닉(Via·Contact·Record-Route 숨김), 미디어 정책(강제 앵커링, 코덱 목록) | SBC | 약 20 | 신뢰 경계. 지금은 `TrustedPeers`와 PAI 정책뿐이다 |
| P1 | CDR: 호마다 한 줄(시작·응답·종료 시각, 종료 원인, 레그, 전환, 봇 세션), 파일과 훅, 개인정보 마스킹(`log-sanitizing.md`) | CDR | 약 8 | 과금·통계·장애 분석 |
| P1 | 관리 API: 설정 조회, 호 목록과 강제 종료, 드레인, 정책 다시 읽기(인증 필요) | ADM | 약 8 | 운영. 지금은 `/healthz` `/readyz` `/metrics` `POST /drain`뿐이다 |
| P1 | SIP over WebSocket(RFC 7118): ws/wss 수신, `transport=ws`, Via `SIP/2.0/WSS`, 연결 기반 응답 경로 | WSK | 약 10 | WebRTC 단말. 봇 엔진용 WebSocket 클라이언트 코드를 서버 쪽으로 넓힌다 |
| P2 | DTLS-SRTP(RFC 5763, 5764), `a=fingerprint`·`a=setup`, use_srtp 확장 | SRT(추가) | 약 10 | WebRTC 미디어. D-40에 따라 범위가 바뀐다 |
| P2 | ICE(RFC 8445): 우선 ICE-lite(공인 IP 서버 쪽), STUN 바인딩 응답·무결성·지문(RFC 8489), rtcp-mux(RFC 5761), BUNDLE은 범위 밖 | ICE | 약 12 | WebRTC 단말. D-41 |
| P2 | 벤더 호환 프로파일: 장비별 헤더·100rel·DTMF 방식 차이를 설정 묶음으로 | CMP | 약 6 | 상용 장비가 정해지면 P1(D-21) |
| P2 | Outbound(RFC 5626): flow 토큰, `ob`, keepalive(CRLF, STUN) | OUT | 약 8 | 등록(REG)과 NAT. D-17에 따라 REG와 묶는다 |

예상 합계는 약 120건이다. M4 요구사항(189건)보다 적지만, 암호 쪽은 건마다 시험 벡터와 교차 확인이 필요하다.

## 3. M4에서 넘어온 것

| 항목 | 내용 | 처리 |
| --- | --- | --- |
| RFR-018 시험 약점 | UAS early 대화가 표에 없어, early 481 시험이 조건을 지워도 통과한다(`review-m4.md` 3장) | S1. early UAS 대화를 표에 올리고 시험을 고친다 |
| 랩 재확인 | 검수 수정과 P2 수정이 든 코드로 `field-test-m3.md` 17장을 다시 돌린다(`m4-gate.md` 5장 2번) | S1 시작 전에 사용자가 실행 |
| 포킹된 두 번째 2xx | Asterisk가 정리하지 않는다. proxy가 대신 BYE하는 선택 옵션 | 결정 대기(D-43) |
| 계정 등록(REG-001~005) | D-17로 P2 | Outbound와 같은 스프린트(S5) |
| 복잡도 | 15 초과 비시험 함수 44개. CI 상한은 30 | 새 코드는 15 목표. 손대는 함수는 그때 나눈다 |
| 소크 | D-35 | M5 게이트 뒤 |

## 4. 일정 (초안)

2주 스프린트 다섯 개와 게이트 주간. 날짜는 D-39~D-43 결정 뒤 확정한다.

| 스프린트 | 내용 | 중간 산출물 |
| --- | --- | --- |
| S1 | `transport.TLS`(수신·발신·연결 표·재사용), SIPS 규칙, SAN 대조, resolver의 `SIPS+D2T`·`_sips._tcp` 실제 연결, 인증서 다시 읽기. RFR-018 시험 수정 | 랩: Asterisk TLS 트렁크(자체 CA) |
| S2 | 봇 엔진 wss·gRPC TLS. SRTP·SRTCP 코덱(RFC 3711 부록 B 시험 벡터), SDES 협상, mctl에 키 전달(키는 로그·지표에 안 나감) | 랩: Asterisk `media_encryption=sdes` |
| S3 | SBC 정책 단계(수용 제어, 정규화, 번호 변환, 토폴로지 은닉, 미디어 정책), CDR | 정책 파일 형식과 다시 읽기 |
| S4 | 관리 API, SIP over WebSocket 서버, DTLS-SRTP·ICE-lite(D-40, D-41 결과에 따라) | 브라우저(SIP.js 또는 JsSIP) 교차 확인 |
| S5 | Outbound·REG(D-17), 벤더 프로파일, 밀린 항목 | — |
| G | 에이전트 검수 다섯 관점, 문서, 판정 | `m5-gate.md` |

미룰 순서: 일정이 밀리면 ① 벤더 프로파일 ② Outbound·REG ③ ICE(full) ④ DTLS-SRTP 순으로 M6에 보낸다. P0(TLS, 봇 TLS, SRTP SDES)는 미루지 않는다.

## 5. 구조 영향

- **전송 계층**: `transport.TCP`의 연결 표와 프레이밍 위에 TLS를 얹는다. 연결 별칭(RFC 5923)은 쓰지 않고 연결 재사용은 RFC 3261 §18 규칙만 따른다. 인증서는 `atomic.Pointer`로 갈아 끼운다.
- **미디어 프로세스**: SRTP는 미디어 프로세스(vbgw-media) 안에서 한다. 시그널링은 키를 mctl로 넘기고 들고 있지 않는다. mctl은 TCP 사설망 또는 Unix 소켓이라는 전제(MCT-013)를 유지하고, 키가 든 명령이 있으므로 `-token` 없는 비loopback 수신은 계속 거부한다.
- **의존성**: 지금은 외부 모듈이 0개다. TLS, SRTP, STUN, ICE-lite는 표준 라이브러리로 된다. DTLS는 표준 라이브러리에 없다(D-40).
- **계층 검사**: `test/depcheck`에 새 패키지(`srtp`, `stun`, `sbc`, `cdr`)의 허용 방향을 더한다. vbgw-media는 SIP 패키지를 링크하지 않는다(D-24)는 규칙을 그대로 둔다.

## 6. 시험과 증빙

| 유형 | 내용 |
| --- | --- |
| 단위 | RFC 시험 벡터: SRTP(RFC 3711 부록 B), STUN(RFC 5769), TLS는 `crypto/tls` 자체 시험에 맡기고 우리 쪽은 SAN 대조·SIPS 규칙·연결 재사용 |
| 퍼저 | SRTP 복호(인증 태그·재생 창), STUN 메시지, SBC 번호 변환 규칙 |
| 교차 확인 | Asterisk(TLS, SDES-SRTP, DTLS-SRTP), 브라우저 WebRTC(SIP.js 또는 JsSIP), 봇 엔진 wss·gRPC TLS(Python websockets, grpcio) |
| 랩 | `field-test-m3.md`에 TLS·SRTP 단계 추가. 패킷 캡처에서 평문 RTP 0건 |
| CI | 지금 기준(race, 커버리지 80 %, `reqcheck -strict`, 스모크, golangci-lint·gocyclo 30) 유지. TLS 스모크 1개 추가 |

## 7. 게이트 기준 (초안)

1. SIP TLS로 호가 성립하고, 인증서 도메인이 다르면 연결을 거부한다.
2. 봇 엔진이 wss와 gRPC TLS로 붙는다.
3. SDES-SRTP 호에서 캡처에 평문 RTP가 없고, 변조한 패킷은 버린다.
4. SBC 정책: 허용되지 않은 출발지·속도 초과는 거부, 토폴로지 은닉 시 내부 주소가 밖으로 나가지 않는다.
5. CDR이 모든 호에 한 줄씩, 개인정보 마스킹 규칙대로 남는다.
6. (D-40, D-41에 따라) 브라우저 단말이 WSS·DTLS-SRTP·ICE-lite로 봇과 통화한다.
7. 에이전트 검수 다섯 관점에서 P0 0, P1 모두 처리.

## 8. 열린 결정 (사용자)

| 제안 ID | 질문 | 선택지 | Claude 제안 |
| --- | --- | --- | --- |
| D-39 | M5 일정과 시작일 | M4 계획의 게이트일(2027-02-19) 뒤에 시작 / 지금 바로 시작 | M4가 앞당겨 끝났으므로 지금 시작하고, 날짜는 S1 끝에 다시 잡는다 |
| D-40 | DTLS를 어떻게 얻나 | ① 직접 구현(DTLS 1.2, ECDHE-ECDSA만, 약 3~4주) ② 외부 모듈 허용(pion/dtls, 의존성 0 원칙 예외) ③ DTLS-SRTP를 M6으로 | ③. 콜봇의 주 경로는 트렁크·SBC(SDES)다. WebRTC 단말 요구가 확정되면 ②를 검토 |
| D-41 | ICE 범위 | ICE-lite만 / full ICE | ICE-lite. VBGW는 공인 주소나 SBC 뒤에 서고, 단말 쪽이 full ICE를 한다 |
| D-42 | 인증서 운영 | 파일 경로 + 다시 읽기(SIGHUP, 관리 API) / ACME 자동 발급 | 파일 + 다시 읽기. ACME는 운영 환경이 정해지면 |
| D-43 | 포킹된 두 번째 2xx | proxy가 ACK·BYE로 정리하는 선택 옵션을 넣는다 / 넣지 않는다 | 기본 끔으로 넣는다(RFC 3261 §16.7은 proxy가 2xx를 모두 넘기라고만 한다. 정리는 UAC 몫이라 기본은 지금 동작) |
