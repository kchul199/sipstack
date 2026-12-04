# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-04, Claude(클라우드 세션, 개인 계정)

## 지금 상태

- 마일스톤: **M5 게이트 진행 중.** S1~S5는 main에 있다(PR #4, #6, #7). G-01(에이전트 검수)을 마치고 P1을 모두 고쳤다.
- 브랜치: `m5-gate`(main에서 시작). PR을 이 갱신과 함께 연다.
- 확인 상태(12/04, `m5-gate`):
  - `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과.
  - 스모크 15개 통과(`vbgw_config.py`에 SIGHUP, `tls.py`에 sip: INVITE over TLS의 sips Contact 추가).
  - `reqcheck -strict` 792/813(열린 21건은 아래).
  - 커버리지 88.6 %(CI 방식, 라이브러리만).
- 결정: D-39~D-46 확정. **D-47(TLS Contact를 sips로) 임시 적용, 사용자 확인 대기.**

## 이번에 한 일 (G-01)

- 다섯 관점 검수 보고서를 `docs/review-m5/`에 두고 결과를 `docs/review-m5.md`에 정리했다. 다섯 관점 모두 P0 없이 조건부 승인이다. 겹치는 지적을 합친 P1은 23건이다.
- P1 23건을 모두 고쳤다. 고친 것마다 회귀 시험을 붙였고, 핵심은 변이로 확인했다. 주요 수정:
  - 보안·암호: SRTP SSRC 표, 방향별 재키, MKI 줄, SRTCP 경합, proxy 입장 우회, RPID 신뢰 경계.
  - proxy: 응답 때 슬롯 반납, 다중 인터페이스 은닉, 호출자 From/To 보존.
  - 등록: 한 번에 한 REGISTER, 모든 상태에서 해제, readyz는 첫 성공까지, 상태 로그.
  - CDR: Close 뒤 Emit, 훅 재시도, 잘린 줄.
  - 미디어·운영: re-INVITE의 ICE 경로, TLS Contact sips, SIGHUP, WS 지표 이름, 관리 API 속도 제한 우선.
  - 문서: 키 교체 세 단계, M4→M5 동작 변경, `architecture.md` M5.
- 같이 고친 P2: F7, D7/F10, F13, D12, V19 일부. 남은 P2 목록은 `review-m5.md` 3장에 있다.

## 다음 할 일 (순서대로)

1. **사용자**: `m5-gate` PR을 확인하고 merge한다. D-47(TLS Contact sips, `-tls-contact transport` 대안)을 확인한다.
2. **G-00 랩 종합(사용자, Mac Docker)**: 아래를 차례로 올리고 각 `summary.txt`를 공유받아 `docs/evidence.md`로 닫는다.
   - `LAB_SECURE=1 ./up.sh`: TLS-026, SRT-025 (18장). **D-47 확인**: Asterisk가 sips Contact를 받아 BYE를 TLS로 보내는지 본다.
   - `LAB_M5=1 ./up.sh`: CMP-008, OUT-009 (19-1장)
   - `LAB_PROXY=1 LAB_HIDE=1 ./up.sh`: SBC-028 (19-2장)
   - Mac 교차 확인: BTL-010(Python websockets·grpcio TLS), WSK-013·ICE-017(브라우저, `test/webrtc/README.md`)
   - LAB_M5, LAB_HIDE는 Docker 없이 만들었다(문법과 합성 캡처로만 확인). 첫 실행에서 막히면 로그를 받아 고친다.
3. **G-02 판정**: `m5-gate.md`(판정, 남은 P2와 M6 이월), 요구사항 상태, README.
4. M5 판정 뒤 제품화 논의(사용자가 M5 뒤로 미룸).

## 막힌 것

- libsrtp 기반 참조 구현(pip 패키지)을 이 작업 환경에 설치하는 것이 허용되지 않았다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.
- 이 작업 환경에는 Docker가 없다. 랩은 사용자 Mac에서만 돈다.

## 사용자 결정 대기

- D-47: TLS 호의 Contact를 `sips:`로(임시 적용). 대안 `-tls-contact transport`.
- `m5-gate` PR merge.

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| TLS-026, SRT-025 | Asterisk TLS·SDES 랩 대기(18장) |
| BTL-010 | Mac 교차 확인 대기 |
| SBC-028 | 은닉 모드 랩 대기(19-2장) |
| CMP-008, OUT-009 | 등록·프로파일 랩 대기(19-1장) |
| WSK-013, ICE-017 | 브라우저 교차 확인 대기 |
| SRT-026 | M6으로 미룸(D-46, 확정) |
| REG-006~017 | 레지스트라 역할, M5 범위 밖 |
