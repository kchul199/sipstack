# M5 게이트 점검 — 작성 2026-12-10 (G-02)

기준은 `m5-plan.md` 8장(게이트 기준)과 `m5-sprints.md` 8장(G-00 랩 종합, G-01 에이전트 검수, G-02 반영과 판정)이다. 결정 D-44(게이트는 S5 뒤 한 번), D-46(SRT-026은 M6), D-47(TLS Contact), D-52(레지스트라 범위 밖), D-56(브라우저 교차 확인은 M6 S4).

경과:
- 코드와 검수: S5를 12/04에 마쳤고, 같은 날 G-01 검수(P1 23건 수정)를 PR #8, #9로 main에 merge했다(`ea0b582`).
- 랩: G-00은 사용자 Mac Docker 랩으로 12/09에 닫았다.
- 그 사이 M6 S1~S3을 먼저 진행했다(D-48: M5 판정은 M6 게이트 전에 끝낸다).

판정 기준 코드는 브랜치 `m6-s4`의 `3625b42`이다. 랩 증빙은 12/09 실행분이고 각 증빙에 커밋을 적었다.

## 1. 게이트 기준

| 기준 (`m5-plan.md` 8장) | 증빙 | 상태 |
| --- | --- | --- |
| 1. SIP TLS로 호가 성립하고, 인증서 도메인이 다르면 연결을 거부한다(F1) | TLS-026: 랩 Asterisk 23.5 TLS 20261209-133805, 세 호 평문 SIP 0. SAN이 틀린 인증서는 양쪽 모두 거부(-134921 vbgw가 거부, -135013 Asterisk가 거부). 단위 시험 TLS-011~019(`TestTLS_VerifyFailureReported` 등). 랩에서 찾은 `;transport=tls` 대상 결함은 고쳤다(TLS-019, `9e2eceb`) | 충족 |
| 2. 봇 엔진이 wss와 grpcs로 붙는다(F2) | BTL-010: 교차 확인 12/09, `BOT_TLS=1 ./run_ws.sh` 15/15(websockets 15.0.1, TLSv1.3), `run_grpcio.sh` 15/15(grpcio 1.86.0), 클라이언트 인증서 요구. 스모크 `vbgw_bot_tls.py` | 충족 |
| 3. SDES-SRTP 호의 캡처에 평문 RTP가 없고, 변조한 패킷은 버린다(F3) | SRT-025: 같은 랩 -133805, SRTP 15,177개, 평문 RTP 0. 변조: `srtp.TestTamperedLeavesStateAlone`, `TestForgedSSRCsDoNotFillTable`(SRT-006), RFC 3711 부록 B 벡터. 스모크 `srtp.py` | 충족 |
| 4. 허용되지 않은 출발지와 상한 초과는 거부하고, 은닉 모드에서 내부 주소가 밖으로 나가지 않는다(F4) | SBC-028: 랩 proxy 은닉 20261209-150819(메시지 59개에 PBX 주소 0), -153246(트렁크 상한 503과 Retry-After). 단위 시험 SBC-001~005(`TestProxySBC`, `TestMaxCalls`), 입장 우회 수정(`TestProxySBCNoBypass`, 검수 S3) | 충족 |
| 5. 모든 호에 CDR이 한 줄씩 마스킹 규칙대로 남는다(F5) | CDR-013: CI 스모크 `vbgw_bot.py`(WS·gRPC 실행마다 1줄, 번호 가림). `cdr.TestRecordSchemaAndMasking`(CDR-003). 드레인 종료 때도 CDR(`cause=drain`, 검수 F9) | 충족 |
| 6. 관리 API는 토큰 없이 열리지 않는다(F6) | `adminapi.TestAPIToken`(ADM-001: 토큰 없음 401, 틀림 401, 미설정 404). M6 S1에서 TLS AEAD만 허용(ADM-011, 검수 P2 S10) | 충족 |
| 7. 브라우저 단말과 SIP 대화가 성립하고 ICE 경로가 확정된다(F7, F9) | 12/09 Chrome 헤드리스(JsSIP 3.10.1): WSS 신호(INVITE, 100, 180, 488, ACK)는 오갔다. 그러나 브라우저가 `UDP/TLS/RTP/SAVPF`로만 제안해 echobot·vbgw 모두 488로 거절했다. 단위 시험·스모크(`ws.py`, WSK-001~012, ICE-001~016)는 통과 | **미충족, D-56으로 M6 S4에 이관.** WSK-013, ICE-017은 DTL-010과 같은 브라우저 실행으로 닫는다 |
| 8. 등록 트렁크로 호가 오가고 연결이 끊긴 뒤 재등록한다(F11). 프로파일만 바꿔 Asterisk 랩이 통과한다(F10) | OUT-009: 랩 Asterisk 등록 20261209-140119(REGISTER 200 67번, 등록 주소로 INVITE 5개, `flap.sh` 90초 단절 뒤 재등록과 호 200). CMP-008: 같은 실행, 프로파일 `asterisk`로 100rel·Session-Expires·ulaw 우선. FreeSWITCH 등록(IOP-002)도 통과 | 충족. Asterisk가 Outbound를 광고하지 않아 Outbound flow는 단위 시험(`TestOutbound`, OUT-001~008)으로만 확인 |
| 9. 에이전트 검수 다섯 관점 P0 0건, P1 모두 처리. CI 기준 통과 | 3장, `review-m5.md`. CI 기준은 2장 | 충족 |

D-40에 따라 DTLS-SRTP(F8)는 M6으로 넘겼다. 그래서 기준 7은 처음부터 "소리 없이 신호와 ICE까지"였다. 그 가정도 틀렸다. 표준 브라우저는 SAVPF 제안을 받아 주지 않으면 대화가 성립하지 않고, ICE 점검도 그 뒤에 시작된다(D-56 배경).

## 2. 품질 지표

| 지표 | 값 |
| --- | --- |
| 시험 | `go test -race ./...` 34개 패키지 통과(12/10, 사용자 Mac). 스모크 15개(CI) |
| 커버리지 | 문장 88.8 %(12/04 `m6-s1`, CI 기준 80 %) |
| 요구사항 | `reqcheck -strict -evidence docs/evidence.md`: 843/864(12/10). 이 중 M5 요구사항으로 열린 것은 4장 |
| 정적 검사 | go vet, gofmt, golangci-lint 0건 |
| 의존성 | 제품 코드 외부 모듈 0(`go.mod`에 require 없음). depcheck는 M6 S1에서 vbgw를 허용 목록으로 바꿨다(검수 D9, OPS-014) |

## 3. 에이전트 검수 (G-01)

2026-12-03~04에 다섯 관점(RFC 준수, 보안, 설계, 기능, 서비스 운영)의 독립 에이전트가 검수했다. 보안 관점은 암호 코드(srtp, stun, certs, 은닉 토큰)를 따로 봤다. 결과와 수정 내역은 [review-m5.md](review-m5.md)에, 원래 보고서는 [review-m5/](review-m5/)에 있다.

| 관점 | 판정 | P0 / P1 / P2 |
| --- | --- | --- |
| 보안 | 조건부 승인 | 0 / 3 / 7 |
| RFC 준수 | 조건부 승인 | 0 / 4 / 8 |
| 설계 | 조건부 승인 | 0 / 6 / 10 |
| 기능 | 조건부 승인 | 0 / 5 / 9 |
| 서비스 운영 | 조건부 승인 | 0 / 9 / 13 |

겹치는 지적을 합친 P1 23건은 모두 고쳤고, 각각 회귀 시험이 있다(`review-m5.md` 2장). 남은 P2(`review-m5.md` 3장)는 게이트 조건이 아니다. M6 S1 F0에서 10건을 처리했다(ICE 오류 응답 상한 S7, 관리 API AEAD S10, 감사 로그, 등록 이름 중복, 드레인 시작 때 등록 해제, SBC 다시 읽기 지표, 빈 규칙 거부, CDR 훅 4xx와 진행 중 건수, depcheck 허용 목록 D9).

## 4. M5 요구사항 중 열린 것

| ID | 이유 | 계획 |
| --- | --- | --- |
| WSK-013, ICE-017 | 브라우저 교차 확인. DTLS-SRTP가 있어야 대화가 성립한다 | M6 S4(D-56) |
| SRT-026 | SRTP 키 수명 90 %에서 재협상 | M6 F7(D-46) |
| REG-006~017 | 레지스트라 역할 | 범위 밖(D-52, D-17) |

## 5. 알려진 한계 (M5 범위 안)

| 항목 | 내용 | 계획 |
| --- | --- | --- |
| Outbound 실장비 | 랩 PBX(Asterisk, FreeSWITCH)가 Outbound를 광고하지 않아 flow keepalive와 flow 실패 재등록은 단위 시험으로만 확인했다 | 상용 장비가 정해지면(D-51) |
| SRTP 교차 확인 | libsrtp 참조 구현과 패킷 단위로 대조하지 못했다. Asterisk(libsrtp) 랩으로 대신했다 | — |
| 등록 재시도 대기 | `ua.Backoff` 첫 대기가 15~30초로 RFC 5626 §4.5 식(30~60초)의 절반이다(검수 P2 R9) | 사용자 결정 대기(HANDOFF) |
| DTMF 폭주 | `LAB_SECURE` 7090 에코 경로에서 키 한 번에 RFC 4733 패킷이 약 1초 동안 초당 약 1,500개 돌았다. Asterisk가 받은 DTMF를 같은 레그로 되돌리고 vbgw-media가 그대로 중계했다 | 원인 확인 중(HANDOFF 4번) |

## 6. 판정

**통과 (2026-12-10). Claude 판정 조건부 통과, 리뷰어(사용자)가 같은 날 승인했다(기준 7은 D-56으로 M6 S4).**

- 기준 9개 중 8개를 충족했다. 기준 7(브라우저)은 DTLS-SRTP 없이는 성립하지 않는다는 것을 12/09 랩에서 확인했고, D-56으로 M6 S4로 옮겼다(사용자 확정).
- 다섯 관점 검수 모두 P0이 없고, P1 23건을 모두 고쳤다. CI 기준(race, 커버리지, `reqcheck -strict`, 스모크, lint)을 통과한다.
- M5 랩 항목(G-00) 여덟 건 중 여섯 건(TLS-026, SRT-025, SBC-028, CMP-008, OUT-009, BTL-010)을 증빙으로 닫았다. 나머지 두 건은 D-56으로 옮겼다.

승인 전에 남은 일:

1. ~~리뷰어(사용자)가 이 판정과 기준 7의 이관(D-56)을 승인한다.~~ 승인됨(2026-12-10).
2. 5장 DTMF 폭주의 원인을 정한다. 게이트 조건은 아니다. 미디어 중계에 속도 상한이 필요하면 M6에서 고친다.
