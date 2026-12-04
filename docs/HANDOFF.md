# 인계 (다른 노트북·다른 계정에서 이어 갈 때 먼저 읽는다)

마지막 갱신: 2026-12-04, Claude(클라우드 세션, 개인 계정)

## 지금 상태

- 마일스톤: **M5 진행 중. S1~S5의 코드가 모두 끝났다.** 남은 것은 M5 게이트(02/10~02/16 예정, D-44)다.
- 브랜치: `m5-s5`(main에서 시작). PR을 이 갱신과 함께 연다. S1~S4는 main에 있다(PR #4, #6).
- 확인 상태(12/04, `m5-s5`):
  - `go vet`, gofmt, golangci-lint 0건, `go test -race ./...` 통과.
  - 스모크 15개 통과(`vbgw_register.py` 새로 추가).
  - `reqcheck -strict` 792/813(열린 21건은 아래).
  - 커버리지 88.5 %(CI 방식, 라이브러리만).
- 결정: D-39~D-45 확정. D-46(SRT-026을 M6으로)은 **임시 적용**, 사용자 확인 대기.

## 이번에 한 일 (S5)

| 항목 | 내용 | 요구사항 |
| --- | --- | --- |
| CI | 커버리지 단계가 실패하면 실패한 시험을 보여 준다. 순서에 기대던 시험(TestAdminCalls) 수정 | — |
| S5-06 | sipproxy `-hide-key`(공유 키 파일, 두 키 교체), `sbc_pending_invites`, ICE 재시작 때 우리 자격 증명 갱신 | SBC-018, ICE-014 |
| F10 | 트렁크 프로파일(`generic`, `asterisk`, 규칙 파일 정의), INFO DTMF | CMP-002~007 |
| F11 | `ua.Registration`, SIP Outbound, transport keepalive(STUN, CRLF), `vbgw -register`, `-instance-file` | REG-001~005·018~020, OUT-001~008 |
| 랩 | `LAB_M5=1`, `LAB_PROXY=1 LAB_HIDE=1`, `analyze_m5.py`, `field-test-m3.md` 19장 | CMP-008, OUT-009, SBC-028 |

자세한 기록: `m5-sprints.md` 11장, 요구사항 상태: `requirements/status.md` 10-M5, 운영: `operations-vbgw.md` 1-2장~1-4장.

## 다음 할 일 (순서대로)

1. **사용자**: `m5-s5` PR을 확인하고 merge한다. D-46을 확인한다.
2. **G-00 랩 종합(사용자, Mac Docker)**: 아래를 차례로 올리고 각 `summary.txt`를 공유받아 `docs/evidence.md`로 닫는다.
   - `LAB_SECURE=1 ./up.sh`: TLS-026, SRT-025 (18장)
   - `LAB_M5=1 ./up.sh`: CMP-008, OUT-009 (19-1장)
   - `LAB_PROXY=1 LAB_HIDE=1 ./up.sh`: SBC-028 (19-2장)
   - Mac 교차 확인: BTL-010(Python websockets·grpcio TLS), WSK-013·ICE-017(브라우저, `test/webrtc/README.md`)
   - LAB_M5, LAB_HIDE는 Docker 없이 만들었다(문법과 합성 캡처로만 확인). 첫 실행에서 막히면 로그를 받아 고친다.
3. **G-01 에이전트 검수**: RFC, 보안, 설계, 기능, 서비스 다섯 관점. 보안은 암호 코드(`srtp`, `stun`, `internal/certs`, `sbc/hide.go`, `transport/ws.go`)를 따로 본다. 보고서 `docs/review-m5.md`.
4. **G-02 반영과 판정**: P0·P1 수정, `m5-gate.md`, `architecture.md`(새 패키지 sbc, cdr, srtp, stun, internal/wsframe, internal/adminapi), README.
5. M5 판정 뒤 제품화 논의(사용자가 M5 뒤로 미룸).

## 막힌 것

- libsrtp 기반 참조 구현(pip 패키지)을 이 작업 환경에 설치하는 것이 허용되지 않았다. SRTP 패킷 단위 교차 확인은 Asterisk 랩(SRT-025)으로 대신한다.
- 이 작업 환경에는 Docker가 없다. 랩은 사용자 Mac에서만 돈다.

## 사용자 결정 대기

- D-46: SRT-026(SRTP 키 수명 재협상)을 M6으로 미룬다(임시 적용).
- 저장소 루트의 `korean_lunar_calendar-0.4.0-py3-none-any.whl`(커밋 07d550b에 들어감): 이 프로젝트와 관계없어 보인다. 지울지.
- `m5-s5` PR merge.

## 열린 요구사항 (`reqcheck -skip`)

| ID | 이유 |
| --- | --- |
| TLS-026, SRT-025 | Asterisk TLS·SDES 랩 대기(18장) |
| BTL-010 | Mac 교차 확인 대기 |
| SBC-028 | 은닉 모드 랩 대기(19-2장) |
| CMP-008, OUT-009 | 등록·프로파일 랩 대기(19-1장) |
| WSK-013, ICE-017 | 브라우저 교차 확인 대기 |
| SRT-026 | M6으로 미룸(D-46) |
| REG-006~017 | 레지스트라 역할, M5 범위 밖 |
