# SIP 스택 기능 요구사항 및 검수 명세

Nov 12, 2026 · @이관철

설계서의 기능을 한 줄씩 검증할 수 있는 최소 단위로 쪼개고, 단위마다 검수 방법과 합격 기준을 붙인다. M1과 M2는 착수 가능한 수준으로, M3 이후는 목록만 둔다.

이 명세는 2026-12-01에 장별 파일로 나눴다(품질 검토 P1-8). 장 번호와 요구사항 ID는 그대로다. `test/reqcheck`는 이 폴더의 모든 `.md`를 읽는다.

| 파일 | 내용 |
|---|---|
| [00-principles.md](00-principles.md) | 작성 원칙, 검수 절차, 확인이 필요한 사항 |
| [m1.md](m1.md) | M1: syntax, transport UDP, transaction |
| [m2.md](m2.md) | M2: dialog, UA, REGISTER, TCP |
| [m3.md](m3.md) | M3: SDP, 미디어, 지터 버퍼, RTCP, PRACK |
| [m4.md](m4.md) | M4: resolver, 전환, 발신번호, B2BUA, 미디어 프로세스, VBG, proxy, 소크, HA (2026-12-02) |
| [m5.md](m5.md) | M5: TLS, 봇 TLS, SRTP, SBC, CDR, 관리 API, SIP over WebSocket, ICE-lite, DTLS-SRTP, 벤더 프로파일, Outbound (초안 2026-12-02) |
| [m6.md](m6.md) | M6: 부하·소크, 성능, 상호 운용, 연동 기능, G.722, DTLS-SRTP, 패키징, 문서 |
| [m7.md](m7.md) | M7(v0.7): 모듈 경로, 공개 서명, `stack` 진입점, Linux 실측 (초안 2026-12-15). 계획은 `../enhancement/` |
| [later.md](later.md) | M3 이후 기능 단위 목록 |
| [design-review.md](design-review.md) | 설계서 2차 검토 반영 요구사항 |
| [status.md](status.md) | 구현 현황과 검수 결과 |
