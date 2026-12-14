# sipstack

Go 표준 라이브러리만으로 처음부터 만든 SIP 스택이다. 그 위에 AI 콜봇 게이트웨이(VBGW)와 SIP proxy·SBC를 올렸다. 저장소: `github.com/kchul199/sipstack`(비공개).

## 한 줄 상태 (2026-12-11)

M1~M6 코드가 끝났고 범위를 동결했다(D-63). M6 게이트를 통과했고(12/14, 사용자 승인), 첫 릴리스 **v0.6.0**을 12/14 냈다. 소크 판정(SOK-003~007)은 Linux 서버를 확보한 뒤 한다(D-65).

| 항목 | 값 |
| --- | --- |
| 요구사항 추적 | 902건 중 884건이 시험 또는 랩 증빙에 연결됨. 열린 18건은 소크 판정 대기 5건(Linux 서버), G.722 ITU 벡터 1건, 범위 밖(레지스트라) 12건 |
| 시험 | `go test -race` 전 패키지, 문장 커버리지 하한 80 %, 스모크 16개, 퍼저(야간), golangci-lint |
| 상호 운용 | Asterisk 23.5, FreeSWITCH 1.11.3, Kamailio 5.6.3 + rtpengine 10.5.3, Chrome(WebRTC) |
| 외부 의존 | 제품 코드 0개(`go.mod`에 `require` 없음) |
| 소크 | 1시간(12/10): 4개 기준 중 3개 통과, 힙 기울기 초과(포화로 판단). 6시간(12/11, Mac)은 환경 문제로 판정하지 않음. Linux 서버에서 다시 |

## 무엇을 하나

- SIP over UDP, TCP, TLS, WebSocket
- B2BUA: 봇 엔진(WebSocket·gRPC, 8·16 kHz) 연결 또는 상담사 브리지
- REFER와 Replaces 전환, 트렁크 등록과 SIP Outbound
- SDES-SRTP, DTLS-SRTP, 브라우저용 ICE-lite
- G.711, G.722, DTMF(RFC 4733, INFO)
- SBC 규칙과 장비 프로파일, CDR, 관리 API, 무중단 드레인
- stateful·stateless proxy와 포킹

아직 하지 않는 것: 레지스트라, TURN, 전체 ICE, DTLS 1.3, opus, 노드 간 진행 중 호 이동.

## 실행 파일

| 실행 파일 | 역할 |
| --- | --- |
| `vbgw` | VBGW 시그널링(UAS, UAC, B2BUA, 호 정책, 전환, 등록, CDR, 드레인) |
| `vbgw-media` | VBGW 미디어(RTP, SRTP, DTLS, 레그 중계, 녹취, 봇 엔진 연결) |
| `sipproxy` | SIP proxy와 SBC |
| `echobot`, `echouas`, `sipsim`, `soak` | 시험·부하·소크 도구 |

## 앞으로

주 목표는 **범용 SIP 스택**이고, 그 중심은 **AI Agent 콜봇 게이트웨이 프레임워크**다(D-64, D-66). 사내 Go 개발자가 스택을 고치지 않고 제품 안에 넣어, 프로젝트마다 다른 PBX·SBC와 사내 AI Agent 플랫폼을 잇는 게이트웨이를 만든다. 기종 차이는 스택이 장비 프로파일로 흡수한다. 지금의 VBGW는 프레임워크 위의 참조 솔루션이 된다. 계획은 "7. 고도화 계획" 페이지에 있다.

## 하위 페이지

1. 구조
2. 마일스톤 이력
3. 품질과 검증
4. 설치와 운영
5. 주요 결정
6. 릴리스 노트 v0.6.0
7. 고도화 계획 (초안)

## 원본 문서

이 페이지들의 원본은 저장소 `docs/`이고, 진행 상태의 원본은 `docs/HANDOFF.md`다.
