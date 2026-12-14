# 2. 마일스톤 이력

원본: 저장소 `docs/m1-plan.md`~`docs/m6-sprints.md`, 게이트 문서 `docs/m*-gate.md`, 결정 `docs/decisions.md`. 공수는 Claude 작업일 기준이다.

## 2.1 한눈에

| 마일스톤 | 기간 | 범위 | 게이트 |
| --- | --- | --- | --- |
| M1 | ~2026-11-16 | SIP 파서와 직렬화, URI, UDP 전송, 트랜잭션 상태 기계, 타이머, 샤드, 상한과 503, 로그·지표 | 자체 점검(`m1-gate.md`). 에이전트 검수 5종, 판정 보류 조건은 D-2, D-3 결정과 재검수 |
| M2 | ~2026-11-19 | 다이얼로그, UAS·UAC 코어, Digest 인증, TCP | 별도 게이트 없음(`m2-plan.md`) |
| M3 | 11-19 ~ 12-01 | SDP와 Offer/Answer, 100rel/PRACK, UPDATE, 세션 타이머, RTP·RTCP, G.711, DTMF, 지터 버퍼, 중계, 시험 콜봇 | **통과 12/01**(`m3-gate.md`). 계획보다 한 달 빠름 |
| M4 | 12-01 ~ 12-02 | DNS(NAPTR, SRV), proxy와 포킹, B2BUA, REFER·Replaces, VBGW 두 프로세스(시그널링·미디어), 봇 엔진 연동(WS, gRPC), HA 1단계, 드레인 | **통과 12/02**(`m4-gate.md`, D-37). P1 25건 수정, `reqcheck` 633/633 |
| M5 | 12-02 ~ 12-10 | SIP over TLS, 봇 TLS, SDES-SRTP, SBC 정책과 장비 프로파일, CDR, 관리 API, SIP over WebSocket, ICE-lite, 트렁크 등록과 SIP Outbound, INFO DTMF, 과부하 제어 | **통과 12/10**(`m5-gate.md`, 사용자 승인). 기준 9개 중 8개 충족, 브라우저는 M6 S4로 이관(D-56) |
| M6 | 12-04 ~ 진행 중 | 소크·성능, FreeSWITCH·SBC 상호 운용, 3xx, Q.850, 착신 전환 정보, multipart SDP, G.722와 봇 16 kHz, DTLS-SRTP, 패키징과 팀 문서 | Claude 판정 조건부 통과 12/14(`m6-gate.md`), 사용자 승인 대기. 기준 8개 중 6개 충족, 소크는 Linux 서버 확보 뒤(D-65), 용량은 부분 충족 |

## 2.2 M6 진행

| 스프린트 | 내용 | PR |
| --- | --- | --- |
| S1 | M5 P2 10건, 런타임 지표, 부하·소크 도구(`sipsim`, `tools/soak`), 호당 실측, `vbgw -max-calls` 기본 500 | #12 |
| S2 | FreeSWITCH 랩, 상호 운용 표(`interop.md`), `freeswitch` 프로파일 | #12 |
| S3 | 3xx 다시 걸기, Q.850, 착신 전환 정보, multipart/mixed SDP, G.722, 봇 16 kHz(규격 v0.4) | #12 |
| S4 | DTLS 1.2 패키지(OpenSSL 3과 교차 확인), 브라우저 DTLS-SRTP, SDES 재키(SRT-026), 1시간 소크 | #14, #17 |
| S5 | 버전 정보, 컨테이너 이미지, systemd 단위, 설정 예시, 릴리스 워크플로, 빠른 시작·런북·플래그 표 | #15, #16, #19 |
| 검수(G-01) | 보안, RFC(두 번), 기능, 운영, 설계 관점 검수. P0 1, P1 6, P2 전부 수정 | #20, #21 |
| 마무리 | 범위 동결(D-63), Mac 6시간 소크는 환경 문제로 판정하지 않음(D-65), 게이트, v0.6.0 | 진행 중 |

## 2.3 일하는 방식

- 요구사항은 장별 표(ID, 요구사항, RFC 절, 검수 유형, 합격 기준)로 쓰고, 시험 함수에 `// req: ID` 태그를 단다. CI의 `reqcheck`가 표와 시험을 대조한다.
- 실장비가 필요한 요구사항은 랩을 돌려 `evidence.md`에 증빙을 적고 닫는다.
- 마일스톤 끝에 독립 에이전트가 여러 관점으로 검수하고(G-01), P0·P1을 고친 뒤 판정한다(G-02). 사용자가 승인한다.
- 범위, 일정, 동작이 바뀌는 결정은 `decisions.md`에 제안으로 적고 사용자가 확정한다.
- main에 직접 커밋하지 않고 PR로 merge한다. merge는 사용자가 한다.
